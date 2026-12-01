//! Cross-process run registry integration tests (mock provider, any host).
//!
//! These tests exercise the *file* side of cross-process control: a sandbox is
//! listed, inspected and cancelled through the registry exactly as another
//! process would do it (`nsk ps` / `nsk cancel`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use nsk_core::policy::IsolationPolicy;
use nsk_core::result::SandboxStatus;
use nsk_core::spec::{CommandSpec, SandboxSpec, WorkspaceSpec};
use nsk_core::state::SandboxState;
use nsk_runtime::run_registry::{RegistryError, RunLiveness, RunRegistry, now_ms};
use nsk_runtime::{SandboxRuntime, SandboxRuntimeBuilder};

/// One shared multi-thread runtime: a SIGCHLD handler is process-global, and
/// per-test runtimes contend for it under parallel load.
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

fn relaxed_policy() -> nsk_core::policy::SandboxPolicy {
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
    p
}

fn sleep_spec(secs: &str) -> SandboxSpec {
    let mut spec = SandboxSpec::new(CommandSpec::new("/bin/sleep").arg(secs));
    spec.workspace = WorkspaceSpec::ephemeral();
    spec.policy = relaxed_policy();
    spec
}

fn registry() -> (tempfile::TempDir, RunRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let reg = RunRegistry::new(dir.path().join("state")).expect("registry");
    (dir, reg)
}

async fn runtime_with(reg: &RunRegistry) -> Arc<dyn SandboxRuntime> {
    Arc::new(
        SandboxRuntimeBuilder::new()
            .with_provider(nsk_provider::create_mock_provider())
            .with_run_registry(reg.clone())
            .build()
            .await
            .expect("runtime"),
    )
}

#[test]
fn heartbeat_keeps_the_record_live() {
    block_on(async {
        let (_tmp, reg) = registry();
        let rt = runtime_with(&reg).await;
        let id = rt.create(sleep_spec("30")).await.expect("create");
        rt.start(id).await.expect("start");

        let first = reg.load(&id).expect("load").expect("record");
        assert_eq!(first.state, SandboxState::Running);
        assert_eq!(first.liveness(now_ms()), RunLiveness::Live);
        assert_eq!(reg.list().expect("list").len(), 1);

        tokio::time::sleep(Duration::from_millis(2500)).await;
        let second = reg.load(&id).expect("load").expect("record");
        assert!(
            second.heartbeat_ms > first.heartbeat_ms,
            "heartbeat must advance: {} -> {}",
            first.heartbeat_ms,
            second.heartbeat_ms
        );
        assert_eq!(second.liveness(now_ms()), RunLiveness::Live);

        rt.cancel(id).await.expect("cancel");
        let _ = rt.wait(id).await.expect("wait");
    });
}

#[test]
fn cancel_through_the_mailbox_stops_the_sandbox() {
    block_on(async {
        let (_tmp, reg) = registry();
        let rt = runtime_with(&reg).await;
        let id = rt.create(sleep_spec("30")).await.expect("create");
        rt.start(id).await.expect("start");
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Exactly what `nsk cancel` does from another process.
        reg.request_cancel(&id).expect("deposit request");

        let result = tokio::time::timeout(Duration::from_secs(15), rt.wait(id))
            .await
            .expect("cancel must complete")
            .expect("wait");
        assert_eq!(result.status, SandboxStatus::Cancelled);
        assert!(
            result.diagnostics.iter().any(|d| d.code == "NSK5003"),
            "the cancel must be attributed to the registry: {:?}",
            result.diagnostics
        );

        let record = reg.load(&id).expect("load").expect("record");
        assert_eq!(record.state, SandboxState::Completed);
        assert_eq!(record.status, Some(SandboxStatus::Cancelled));
        assert!(record.cancel_requested);
        assert_eq!(record.liveness(now_ms()), RunLiveness::Finished);
        assert!(record.usage.is_some(), "terminal record carries usage");
    });
}

#[test]
fn terminal_record_is_published_without_an_explicit_finalize() {
    block_on(async {
        let (_tmp, reg) = registry();
        let rt = runtime_with(&reg).await;
        let mut spec = SandboxSpec::new(CommandSpec::new("/bin/echo").arg("record"));
        spec.policy = relaxed_policy();
        let result = rt.execute(spec).await.expect("execute");

        let record = reg.load(&result.id).expect("load").expect("record");
        assert_eq!(record.state, SandboxState::Completed);
        assert_eq!(record.status, Some(SandboxStatus::Success));
        assert_eq!(record.exit_code, Some(0));
        assert!(record.pid > 0, "the child pid is recorded");
        assert_eq!(record.owner_pid, std::process::id());
        assert!(!record.command.is_empty());
        assert!(record.workspace.is_some());
        // Records outlive the process that wrote them.
        assert_eq!(reg.list().expect("list").len(), 1);
    });
}

#[test]
fn cancelling_a_finished_run_is_refused_not_silent() {
    block_on(async {
        let (_tmp, reg) = registry();
        let rt = runtime_with(&reg).await;
        let mut spec = SandboxSpec::new(CommandSpec::new("/bin/echo"));
        spec.policy = relaxed_policy();
        let result = rt.execute(spec).await.expect("execute");
        assert!(matches!(
            reg.request_cancel(&result.id),
            Err(RegistryError::Finished(_, SandboxState::Completed))
        ));
    });
}

#[test]
fn registry_disabled_writes_nothing() {
    block_on(async {
        let (_tmp, reg) = registry();
        let rt: Arc<dyn SandboxRuntime> = Arc::new(
            SandboxRuntimeBuilder::new()
                .with_provider(nsk_provider::create_mock_provider())
                .build()
                .await
                .expect("runtime"),
        );
        let mut spec = SandboxSpec::new(CommandSpec::new("/bin/echo"));
        spec.policy = relaxed_policy();
        let _ = rt.execute(spec).await.expect("execute");
        assert!(
            reg.list().expect("list").is_empty(),
            "phase-1 single-process mode must not touch the registry"
        );
    });
}
