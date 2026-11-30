//! AppContainer security verification suite (§11.5) — Windows CI only.
//!
//! The design document requires the AppContainer isolation boundary to be
//! confirmed by **real security testing** before any capability may be
//! claimed (§11.5), and the fail-closed posture forbids claiming an
//! unwired boundary (§2.4). These tests exercise the real machinery:
//!
//! * profile lifecycle — create / derive (name-deterministic SID) /
//!   re-open / delete;
//! * token facts — a child spawned via `spawn_in_appcontainer` really
//!   carries an AppContainer token (queried by the parent while the child
//!   is still suspended, so the child cannot spoof it), while the parent
//!   is not in a container;
//! * filesystem boundary — a write outside the granted scope is denied,
//!   while a write into a directory explicitly granted to the container
//!   SID succeeds (positive control: the child *can* run and write);
//! * network boundary — a loopback connect from inside the container is
//!   denied (no capability granted), confirmed both by the child exit
//!   code and by the listener never accepting a connection;
//! * *provider wiring* — a policy that requests filesystem/network
//!   isolation really runs its process inside the container: the workspace
//!   is writable from the child while a host directory outside the granted
//!   scope is not.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nsk_core::policy::{IsolationPolicy, SandboxPolicy};
use nsk_core::result::{ExitInfo, SandboxResult, SandboxStatus};
use nsk_core::spec::{CommandSpec, SandboxSpec, WorkspaceSpec};
use nsk_provider_windows::WindowsProvider;
use nsk_provider_windows::appcontainer::{
    AppContainerProfile, grant_access, process_token_is_appcontainer,
};
use nsk_provider_windows::spawn::spawn_in_appcontainer;
use nsk_runtime::{SandboxRuntime, SandboxRuntimeBuilder};
use nsk_supervisor::monitor::ChildExit;
use nsk_supervisor::process::ProcessSpec;

/// Unique, rules-compliant profile name per test process (letters/digits/
/// dots, ≤ 50 chars).
fn unique_name(tag: &str) -> String {
    format!("nsk.sandbox.t{tag}.{}", std::process::id())
}

/// Create a throwaway profile, or skip the test when the host cannot
/// create AppContainer profiles (the probe reports that case honestly as
/// unverified; there is no boundary to assert here). The returned guard
/// deletes the profile on drop.
fn profile_or_skip(tag: &str) -> Option<(AppContainerProfile, ProfileCleanup)> {
    let name = unique_name(tag);
    match AppContainerProfile::create_or_open(&name) {
        Ok(p) => Some((p, ProfileCleanup(name))),
        Err(e) => {
            eprintln!("skipping: AppContainer profile creation unavailable on this host: {e}");
            None
        }
    }
}

struct ProfileCleanup(String);
impl Drop for ProfileCleanup {
    fn drop(&mut self) {
        if let Ok(p) = AppContainerProfile::derive(&self.0) {
            let _ = p.delete();
        }
    }
}

/// Collapse multi-line tool output into one log line so CI greps see it.
fn one_line(s: &str) -> String {
    s.replace(['\r', '\n', '\t'], " | ")
}

/// Dump a path's DACL + integrity label. Only visible when the test fails
/// (the harness captures output of passing tests), which is exactly when
/// someone needs to know what the grant actually wrote to disk.
fn dump_acl(tag: &str, path: &std::path::Path) {
    let text = match std::process::Command::new("icacls").arg(path).output() {
        Ok(o) => format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => format!("icacls failed: {e}"),
    };
    eprintln!("ACDIAG[acl:{tag}] {}", one_line(&text));
}

/// Run one simple container command and **require exit code 0**. Every
/// control is hard-asserted: the test must never pass because a later step
/// happened to create a file an earlier step was supposed to create (the
/// vacuous-assertion failure mode this suite exists to avoid). The
/// captured output is printed either way so a failure report shows what
/// the child actually said.
async fn ac_ok(
    profile: &AppContainerProfile,
    cwd: &std::path::Path,
    tag: &str,
    cmd: &str,
) -> (String, String) {
    let (info, out, err) = run_container(profile, cwd, cmd).await;
    eprintln!(
        "ACDIAG[step:{tag}] exit={:?} stdout={:?} stderr={:?}",
        info.exit_code,
        one_line(&out),
        one_line(&err)
    );
    assert_eq!(
        info.exit_code,
        Some(0),
        "container step {tag:?} failed: `{cmd}` → exit={:?} stdout={:?} stderr={:?}",
        info.exit_code,
        one_line(&out),
        one_line(&err)
    );
    (out, err)
}

fn argv_spec(cwd: &std::path::Path, argv: &[&str]) -> ProcessSpec {
    let (program, args) = argv.split_first().expect("argv must not be empty");
    let mut spec = ProcessSpec::new(*program);
    for arg in args {
        spec = spec.arg(*arg);
    }
    // The child runs with the directory under test as its CWD and uses
    // plain relative names, so no command line carries a quoted path (cmd
    // does not follow MSVCRT quote rules) and no batch file is involved.
    // With an *ungranted* CWD, `cmd /C <script.bat>` was refused with
    // "Access is denied." even though `type` read the same script (Windows
    // CI, 2026-11-30); an accessible CWD plus inline commands avoids that
    // cmd-side failure mode entirely.
    spec.cwd = Some(cwd.to_path_buf());
    // CreateProcess rejects a custom environment block without SystemRoot
    // (ERROR_ENVVAR_NOT_FOUND, 203).
    spec.env = nsk_provider_windows::spawn::minimal_child_env();
    // Suspended so the parent can inspect the token before the first
    // instruction runs (no-escape-window contract, §11.3).
    spec.creation_flags = nsk_provider_windows::CREATE_SUSPENDED;
    spec
}

/// `cmd /C <script>` spec — the form every filesystem assertion uses.
fn container_spec(cwd: &std::path::Path, script: &str) -> ProcessSpec {
    argv_spec(cwd, &["cmd.exe", "/C", script])
}

/// Spawn a container child running `argv`, resume it, wait for exit and
/// drain its pipes. Returns (exit info, stdout, stderr) so assertions can
/// quote what the child actually said — a silent "file absent" is
/// ambiguous between "denied" and "child broken".
async fn run_container_argv(
    profile: &AppContainerProfile,
    cwd: &std::path::Path,
    argv: &[&str],
) -> (ExitInfo, String, String) {
    use std::io::Read;
    let child = spawn_in_appcontainer(&argv_spec(cwd, argv), profile)
        .expect("AppContainer spawn must succeed once profile creation works");
    nsk_provider_windows::job::resume_process_threads(child.pid).expect("resume container child");
    let waited = tokio::time::timeout(Duration::from_secs(30), child.exit)
        .await
        .expect("container child must exit within 30s");
    let info = match waited {
        ChildExit::Exited(info) => info,
        ChildExit::WaitFailed(msg) => panic!("container child wait failed: {msg}"),
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut out_file = child.stdout;
    let mut err_file = child.stderr;
    let _ = out_file.read_to_string(&mut stdout);
    let _ = err_file.read_to_string(&mut stderr);
    (info, stdout, stderr)
}

/// `cmd /C <script>` convenience wrapper over [`run_container_argv`].
async fn run_container(
    profile: &AppContainerProfile,
    cwd: &std::path::Path,
    script: &str,
) -> (ExitInfo, String, String) {
    run_container_argv(profile, cwd, &["cmd.exe", "/C", script]).await
}

/// Space-free `%SystemRoot%\System32\<name>` path.
fn system_tool(name: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    std::path::Path::new(&root)
        .join("System32")
        .join(name)
        .display()
        .to_string()
}

#[test]
fn profile_lifecycle_and_sid_stability() {
    let Some((profile, _guard)) = profile_or_skip("lc") else {
        return;
    };
    let sid = profile.sid_string().expect("sid string");
    assert!(
        sid.starts_with("S-1-15-2-"),
        "AppContainer SIDs live under S-1-15-2, got {sid}"
    );

    // Derivation is name-deterministic and independent of creation.
    let derived = AppContainerProfile::derive(profile.name()).expect("derive");
    assert_eq!(sid, derived.sid_string().unwrap());

    // Re-opening an existing profile yields the same identity.
    let reopened = AppContainerProfile::create_or_open(profile.name()).expect("re-open");
    assert_eq!(sid, reopened.sid_string().unwrap());
}

#[tokio::test]
async fn container_child_token_is_appcontainer() {
    let Some((profile, _guard)) = profile_or_skip("tok") else {
        return;
    };

    // Contrast fact: this test process is not itself in a container.
    let facts = nsk_provider_windows::appcontainer::detect().expect("detect");
    assert!(!facts.in_appcontainer);

    let child = spawn_in_appcontainer(&container_spec(&std::env::temp_dir(), "exit 0"), &profile)
        .expect("spawn");
    // The child is still suspended: the token fact cannot race with exit.
    let is_ac = process_token_is_appcontainer(child.pid).expect("token query");
    nsk_provider_windows::job::resume_process_threads(child.pid).expect("resume");
    let waited = tokio::time::timeout(Duration::from_secs(30), child.exit)
        .await
        .expect("child must exit");
    assert!(
        matches!(waited, ChildExit::Exited(ref i) if i.exit_code == Some(0)),
        "trivial container child must run to exit 0, got {waited:?}"
    );
    assert!(
        is_ac,
        "child spawned with SECURITY_CAPABILITIES must carry an AppContainer token"
    );
}

#[tokio::test]
async fn filesystem_boundary_denies_outside_and_allows_granted() {
    let Some((profile, _guard)) = profile_or_skip("fs") else {
        return;
    };

    let root = tempfile::tempdir().expect("tempdir");
    let granted = root.path().join("granted");
    let granted_sibling = root.path().join("granted2");
    let denied = root.path().join("denied");
    std::fs::create_dir_all(&granted).unwrap();
    std::fs::create_dir_all(&granted_sibling).unwrap();
    std::fs::create_dir_all(&denied).unwrap();
    // Conjunctive AppContainer check: without this grant (DACL ACE + Low
    // mandatory label) even the owning user's files are unreachable from
    // inside the container.
    grant_access(&granted, &profile).expect("grant container SID on granted dir");
    grant_access(&granted_sibling, &profile).expect("grant container SID on sibling dir");
    dump_acl("granted", &granted);

    // The child runs with the granted dir as its CWD and writes with
    // plain relative names: no quoted path ever reaches cmd (which does
    // not follow MSVCRT quote rules) and no batch file is involved.
    let ok_marker = granted.join("ok.txt");
    let sibling_marker = granted_sibling.join("ok2.txt");
    let denied_target = denied.join("escape.tmp");
    let sibling_rel = format!(
        "..\\{}\\ok2.txt",
        granted_sibling.file_name().unwrap().to_string_lossy()
    );
    let denied_rel = format!(
        "..\\{}\\escape.tmp",
        denied.file_name().unwrap().to_string_lossy()
    );

    // Control 1: the container can read a system file at all — spawn,
    // pipes and cmd startup work.
    ac_ok(
        &profile,
        &granted,
        "read-system",
        "type %SystemRoot%\\System32\\drivers\\etc\\hosts",
    )
    .await;

    // Control 2 (positive control): the exact command form the denial
    // test uses, but inside the granted scope, must succeed. Without this
    // the denial below would be indistinguishable from a broken child.
    ac_ok(&profile, &granted, "write-granted", "echo nsk>ok.txt").await;
    let content = std::fs::read_to_string(&ok_marker)
        .unwrap_or_else(|e| panic!("write control produced no readable file: {e}"));
    assert!(content.contains("nsk"));

    // Control 3: the same `..`-relative form the denial uses, but aimed at
    // a *granted* sibling. This proves `..` traversal and sibling lookup
    // work from inside the container, so the refusal below can only come
    // from the missing grant on the denied dir — not from an unresolvable
    // path.
    ac_ok(
        &profile,
        &granted,
        "write-granted-sibling",
        &format!("echo nsk>{sibling_rel}"),
    )
    .await;
    assert!(
        sibling_marker.exists(),
        "the granted sibling write reported exit 0 but produced no file: {}",
        sibling_marker.display()
    );

    // The security assertion: the same write one directory up — a sibling
    // the container SID was never granted — must be denied.
    let (info, out, err) =
        run_container(&profile, &granted, &format!("echo nsk>{denied_rel}")).await;
    assert!(
        !denied_target.exists(),
        "AppContainer child wrote {} outside its granted scope — boundary NOT enforced; \
         exit={:?} stderr={:?}",
        denied_target.display(),
        info.exit_code,
        one_line(&err)
    );
    assert!(
        matches!(info.exit_code, Some(code) if code != 0),
        "the refused write must report a non-zero exit, not be silently skipped; \
         exit={:?} stdout={:?} stderr={:?}",
        info.exit_code,
        one_line(&out),
        one_line(&err)
    );
}

#[tokio::test]
async fn network_boundary_denies_loopback_connect() {
    let Some((profile, _guard)) = profile_or_skip("net") else {
        return;
    };

    // A granted scope serves as the child's CWD: the container must be able
    // to start at all there, so a failing connect can only be a network
    // decision.
    let root = tempfile::tempdir().expect("tempdir");
    let scope = root.path().join("scope");
    std::fs::create_dir_all(&scope).expect("probe scope");
    grant_access(&scope, &profile).expect("grant container SID on probe scope");

    // curl is spawned *directly* by this process with the container
    // identity, never through `cmd /C`: a container child asking cmd to
    // start a second process inside the container was refused with
    // "Access is denied." (exit 1) on Windows CI, 2026-11-30, while the
    // parent-side spawn of the same image works.
    let curl = system_tool("curl.exe");
    let (info, out, err) = run_container_argv(&profile, &scope, &[&curl, "-s", "--version"]).await;
    assert_eq!(
        info.exit_code,
        Some(0),
        "curl must run inside the container, otherwise the denial below is meaningless; \
         stdout={:?} stderr={:?}",
        one_line(&out),
        one_line(&err)
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    // No capability is granted to the container, so the connect must fail:
    // curl exits 7 (refused outright) or 28 (timed out on a dropped SYN).
    let url = format!("http://127.0.0.1:{port}/");
    let (info, out, err) =
        run_container_argv(&profile, &scope, &[&curl, "-s", "-m", "5", &url]).await;

    // Authoritative check first: no connection ever reached the listener.
    // On a broken boundary curl's SYN would be sitting in the accept
    // backlog even though nothing responded to it.
    std::thread::sleep(Duration::from_millis(200));
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("a connection from the AppContainer reached the listener"),
        Err(e) => panic!("listener accept failed unexpectedly: {e}"),
    }
    assert!(
        matches!(info.exit_code, Some(7) | Some(28)),
        "loopback connect from inside the container must be denied (curl exit 7 refused / 28 \
         dropped-SYN timeout), got {:?}; stdout={:?} stderr={:?}",
        info.exit_code,
        one_line(&out),
        one_line(&err)
    );
}

/// Policy the AppContainer can honor: filesystem + network isolation, no
/// root remap (there is none on Windows), host paths denied by the
/// container ACLs. Process/ipc/uts namespaces do not exist on Windows.
fn container_policy() -> SandboxPolicy {
    let mut p = SandboxPolicy::minimal();
    p.isolation = IsolationPolicy {
        isolate_process: false,
        isolate_filesystem: true,
        isolate_network: true,
        isolate_ipc: false,
        isolate_uts: false,
    };
    p.filesystem.isolate_root = false;
    p.filesystem.deny_host_paths = true;
    p.security.no_new_privileges = false;
    p
}

/// Runtime over the real provider; `None` when this host cannot verify the
/// AppContainer boundary (nothing to wire, nothing to assert).
async fn container_runtime() -> Option<Arc<dyn SandboxRuntime>> {
    let provider: Arc<dyn nsk_provider::traits::SandboxProvider> = Arc::new(WindowsProvider::new());
    let caps = provider.probe().await.expect("probe");
    if !caps.isolation.filesystem_isolation.is_available() {
        eprintln!(
            "skipping: the AppContainer boundary is not verified on this host; diagnostics: {:#?}",
            caps.diagnostics
        );
        return None;
    }
    Some(Arc::new(
        SandboxRuntimeBuilder::new()
            .with_provider(provider)
            .build()
            .await
            .expect("runtime"),
    ))
}

/// Run one `cmd /C <script>` inside the sandbox rooted at `root`.
async fn run_script(rt: &Arc<dyn SandboxRuntime>, root: &Path, script: &str) -> Arc<SandboxResult> {
    let command = CommandSpec::new("cmd.exe").args(["/C".to_string(), script.to_string()]);
    let mut spec = SandboxSpec::new(command);
    // A caller-owned workspace root: the sandbox is expected to write here
    // (kernel-created workspaces would be removed before we could look).
    spec.workspace = WorkspaceSpec {
        root: root.to_path_buf(),
        writable_paths: Vec::new(),
        readonly_paths: Vec::new(),
        cleanup_on_exit: false,
    };
    spec.policy = container_policy();
    rt.execute(spec).await.expect("sandbox execution")
}

/// §11.5 wiring: the execution path really enters the container. The
/// workspace is writable from inside (positive control), a sibling host
/// directory the container SID was never granted is not.
#[tokio::test]
async fn provider_runs_sandbox_inside_the_container() {
    let Some(rt) = container_runtime().await else {
        return;
    };

    let pid = std::process::id();
    // The denied directory is a *sibling* of the workspace root, so the
    // child reaches it with the same relative form the granted write uses —
    // no quoted absolute path ever reaches cmd.
    let root: PathBuf = std::env::temp_dir().join(format!("nsk-ac-ws-{pid}"));
    let denied: PathBuf = std::env::temp_dir().join(format!("nsk-ac-denied-{pid}"));
    std::fs::create_dir_all(&root).expect("workspace root");
    std::fs::create_dir_all(&denied).expect("denied dir");
    let _cleanup = TempDirs(vec![root.clone(), denied.clone()]);

    // Positive control: a relative write inside the granted workspace.
    let inside = run_script(&rt, &root, "echo nsk>inside.tmp").await;
    assert_eq!(
        inside.status,
        SandboxStatus::Success,
        "the workspace must be writable from inside the container; \
         exit={:?} stderr={:?}",
        inside.exit_info.as_ref().and_then(|i| i.exit_code),
        one_line(&inside.output.stderr.text())
    );
    assert!(
        root.join("inside.tmp").exists(),
        "the granted-scope write reported success but produced no file"
    );

    // The boundary: the same write one directory up, into a directory the
    // container SID was never granted, must be refused.
    let denied_rel = format!("..\\nsk-ac-denied-{pid}\\escape.tmp");
    let outside = run_script(&rt, &root, &format!("echo nsk>{denied_rel}")).await;
    let escape = denied.join("escape.tmp");
    assert!(
        !escape.exists(),
        "the container wrote {} outside its granted scope — the execution path is not \
         confined; status={:?} stderr={:?}",
        escape.display(),
        outside.status,
        one_line(&outside.output.stderr.text())
    );
    assert_ne!(
        outside.status,
        SandboxStatus::Success,
        "the refused out-of-scope write must report a failure, not be silently skipped"
    );
}

/// Remove the caller-owned workspaces when the test ends (they are not
/// kernel-created, so the runtime leaves them in place).
struct TempDirs(Vec<PathBuf>);

impl Drop for TempDirs {
    fn drop(&mut self) {
        for dir in &self.0 {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
