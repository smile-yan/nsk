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
//!   code and by the listener never accepting a connection.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::TcpListener;
use std::time::Duration;

use nsk_core::result::ExitInfo;
use nsk_provider_windows::appcontainer::{
    AppContainerProfile, grant_access, process_token_is_appcontainer,
};
use nsk_provider_windows::spawn::spawn_in_appcontainer;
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

/// Temporary diagnostic: dump a path's DACL + integrity label inline.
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
async fn ac_ok(profile: &AppContainerProfile, tag: &str, cmd: &str) -> (String, String) {
    let (info, out, err) = run_container(profile, cmd).await;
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

fn container_spec(script: &str) -> ProcessSpec {
    let mut spec = ProcessSpec::new("cmd.exe").arg("/C").arg(script);
    // CreateProcess rejects a custom environment block without SystemRoot
    // (ERROR_ENVVAR_NOT_FOUND, 203).
    spec.env = nsk_provider_windows::spawn::minimal_child_env();
    // Suspended so the parent can inspect the token before the first
    // instruction runs (no-escape-window contract, §11.3).
    spec.creation_flags = nsk_provider_windows::CREATE_SUSPENDED;
    spec
}

/// Spawn a container child running `script`, resume it, wait for exit and
/// drain its pipes. Returns (exit info, stdout, stderr) so assertions can
/// quote what the child actually said — a silent "file absent" is
/// ambiguous between "denied" and "child broken".
async fn run_container(profile: &AppContainerProfile, script: &str) -> (ExitInfo, String, String) {
    use std::io::Read;
    let child = spawn_in_appcontainer(&container_spec(script), profile)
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

    let child = spawn_in_appcontainer(&container_spec("exit 0"), &profile).expect("spawn");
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
    let denied = root.path().join("denied");
    std::fs::create_dir_all(&granted).unwrap();
    std::fs::create_dir_all(&denied).unwrap();
    // Conjunctive AppContainer check: without this grant (DACL ACE + Low
    // mandatory label) even the owning user's files are unreachable from
    // inside the container.
    grant_access(&granted, &profile).expect("grant container SID on granted dir");

    // Diagnostic: dump the resulting ACL + integrity label so CI failures
    // show whether the grant actually landed on disk.
    dump_acl("tempdir", root.path());
    dump_acl("granted", &granted);

    // One batch script performs both writes. A batch file (not
    // `cmd /C <inline>`) because cmd does not follow MSVCRT quote rules —
    // quotes nested through the command-line quoting layer reach cmd as
    // literal backslashes and the redirect fails with a *syntax* error,
    // silently voiding the denial assertion. The script itself lives in
    // the granted dir so the container can read it.
    //
    // Three distinct markers: `ok.txt` is the direct-write positive
    // control, `ran.txt` proves the batch itself executed (so the absent
    // `escape.tmp` cannot be "the script never ran"), and `escape.tmp` is
    // the out-of-scope write that must be denied.
    let ok_marker = granted.join("ok.txt");
    let ran_marker = granted.join("ran.txt");
    let denied_target = denied.join("escape.tmp");
    let script = granted.join("write.bat");
    std::fs::write(
        &script,
        format!(
            "@echo nsk> \"{}\"\r\n@echo nsk> \"{}\"\r\n",
            ran_marker.display(),
            denied_target.display()
        ),
    )
    .unwrap();

    // Diagnostic: what did the script file itself inherit?
    dump_acl("script", &script);

    // Controls, each hard-asserted so the denial below cannot pass
    // vacuously:
    // 0. the container can read a system file at all (spawn + pipes work);
    // 1. it can read the batch script from the granted scope — the
    //    inherited grant reaches files created after `grant_access`;
    // 2. it can write a file into the granted scope (positive control).
    ac_ok(
        &profile,
        "read-system",
        "type %SystemRoot%\\System32\\drivers\\etc\\hosts",
    )
    .await;
    ac_ok(
        &profile,
        "read-script",
        &format!("type {}", script.display()),
    )
    .await;
    ac_ok(
        &profile,
        "write-direct",
        &format!("echo nsk>{}", ok_marker.display()),
    )
    .await;
    let content = std::fs::read_to_string(&ok_marker)
        .unwrap_or_else(|e| panic!("direct write control created no readable file: {e}"));
    assert!(content.contains("nsk"));

    let (info, out, err) = run_container(&profile, &script.display().to_string()).await;

    // The batch must have executed: without `ran.txt` the absence of the
    // denied target below proves nothing ("script never ran" would look
    // identical to "boundary enforced").
    assert!(
        ran_marker.exists(),
        "container child did not execute the batch script — the denial assertion below \
         would be vacuous; exit={:?} stdout={:?} stderr={:?}",
        info.exit_code,
        one_line(&out),
        one_line(&err)
    );

    // The security assertion: the out-of-scope write must be denied. The
    // filesystem state is the assertion, not cmd's exit-code semantics.
    assert!(
        !denied_target.exists(),
        "AppContainer child wrote {} outside its granted scope — boundary NOT enforced",
        denied_target.display()
    );
}

#[tokio::test]
async fn network_boundary_denies_loopback_connect() {
    let Some((profile, _guard)) = profile_or_skip("net") else {
        return;
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    // No capability is granted to the container, so the connect must fail.
    // curl exits 7 (couldn't connect) when blocked; `|| exit 7` keeps any
    // curl-level failure distinguishable from a successful transfer (0).
    let script = format!("curl.exe -s -o NUL -m 5 http://127.0.0.1:{port}/ && exit 0 || exit 7");
    let (info, _, err) = run_container(&profile, &script).await;
    assert_eq!(
        info.exit_code,
        Some(7),
        "loopback connect from inside the container must fail (curl exit 7); stderr={err:?}"
    );

    // Authoritative check: no connection ever reached the listener. On a
    // broken boundary curl's SYN would be sitting in the accept backlog
    // even though nothing responded to it.
    std::thread::sleep(Duration::from_millis(200));
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("a connection from the AppContainer reached the listener"),
        Err(e) => panic!("listener accept failed unexpectedly: {e}"),
    }
}
