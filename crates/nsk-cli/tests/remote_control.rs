//! True cross-process control test: `nsk run` in one process, `nsk ps` /
//! `nsk cancel` / `nsk inspect` in others.
//!
//! This is the end-to-end proof for the "remote cancel" gap: nothing here
//! shares memory with the owner, only the run registry on disk.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn nsk() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nsk"))
}

/// Run a command with the registry redirected to `state`.
fn with_state<'a>(cmd: &'a mut Command, state: &Path) -> &'a mut Command {
    cmd.env("NSK_STATE_DIR", state)
}

fn ps_json(state: &Path, all: bool) -> serde_json::Value {
    let mut cmd = nsk();
    with_state(&mut cmd, state);
    cmd.args(["ps", "--json"]);
    if all {
        cmd.arg("--all");
    }
    let out = cmd.output().expect("ps");
    assert!(out.status.success(), "ps failed: {:?}", out);
    serde_json::from_slice(&out.stdout).expect("ps json")
}

/// Wait until a record exists (and optionally until it is running).
fn wait_for_record(state: &Path, timeout: Duration) -> serde_json::Value {
    let deadline = Instant::now() + timeout;
    loop {
        let views = ps_json(state, true);
        if let Some(view) = views.as_array().and_then(|a| a.first()) {
            return view.clone();
        }
        assert!(Instant::now() < deadline, "no run record appeared in time");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn run_can_be_cancelled_from_another_process() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");

    // Owner process: a sandbox that would outlive this test by far.
    let mut owner = Command::new(env!("CARGO_BIN_EXE_nsk"));
    owner
        .env("NSK_STATE_DIR", &state)
        .args([
            "run",
            "--no-isolation",
            "--provider",
            "mock",
            "--",
            "/bin/sleep",
            "60",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let owner = owner.spawn().expect("spawn nsk run");

    let view = wait_for_record(&state, Duration::from_secs(15));
    let record = &view["record"];
    let id = record["id"].as_str().expect("id").to_string();
    let short = &id[..8];
    assert_eq!(view["liveness"], "live", "record: {record}");
    assert_eq!(record["state"], "running", "record: {record}");
    assert_eq!(record["command"], "/bin/sleep 60");
    assert!(record["pid"].as_u64().unwrap_or(0) > 0);

    // `nsk ps` (default view) sees it too.
    let mut ps = nsk();
    with_state(&mut ps, &state);
    let table = ps.arg("ps").output().expect("ps table");
    let table = String::from_utf8_lossy(&table.stdout);
    assert!(table.contains(short), "ps table: {table}");

    // Cancel from this process — it never talks to the child, only to the
    // owner's mailbox.
    let mut cancel = nsk();
    with_state(&mut cancel, &state);
    let out = cancel
        .args(["cancel", short, "--timeout", "20"])
        .output()
        .expect("cancel");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(130), "cancel output: {text}");
    assert!(text.contains("Cancelled"), "cancel output: {text}");

    // The owner exits with the cancelled code and reports the same status.
    let owner_out = owner.wait_with_output().expect("owner exit");
    assert_eq!(owner_out.status.code(), Some(130));
    let owner_text = format!(
        "{}{}",
        String::from_utf8_lossy(&owner_out.stdout),
        String::from_utf8_lossy(&owner_out.stderr)
    );
    assert!(
        owner_text.contains("Cancelled"),
        "owner output: {owner_text}"
    );

    // The terminal record survives the owner process.
    let views = ps_json(&state, true);
    let view = &views.as_array().expect("array")[0];
    assert_eq!(view["liveness"], "finished");
    assert_eq!(view["record"]["state"], "completed");
    assert_eq!(view["record"]["status"], "cancelled");
    assert_eq!(view["record"]["cancel_requested"], true);

    // `inspect --id` reads it from the registry.
    let mut inspect = nsk();
    with_state(&mut inspect, &state);
    let out = inspect
        .args(["inspect", "--id", &id, "--json"])
        .output()
        .expect("inspect");
    // `inspect` mirrors `run`'s exit classification (cancelled = 130).
    assert_eq!(out.status.code(), Some(130), "inspect failed: {out:?}");
    let record: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
    assert_eq!(record["status"], "cancelled");
}

#[test]
fn cancel_reports_unknown_ids_and_finished_runs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");

    let mut cancel = nsk();
    with_state(&mut cancel, &state);
    let out = cancel
        .args(["cancel", "00000000-0000-0000-0000-000000000000"])
        .output()
        .expect("cancel unknown");
    assert_eq!(out.status.code(), Some(4));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("not tracked") || text.contains("no tracked"),
        "{text}"
    );

    // A completed run refuses a cancel but still reports its status.
    let mut run = nsk();
    with_state(&mut run, &state);
    let out = run
        .args([
            "run",
            "--no-isolation",
            "--provider",
            "mock",
            "--json",
            "--",
            "/bin/echo",
            "done",
        ])
        .output()
        .expect("run echo");
    assert_eq!(out.status.code(), Some(0));
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).expect("result json");
    let id = result["id"].as_str().expect("id");

    let mut cancel = nsk();
    with_state(&mut cancel, &state);
    let out = cancel
        .args(["cancel", id])
        .output()
        .expect("cancel finished");
    assert_eq!(out.status.code(), Some(0), "a finished run is not an error");
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("already finished"), "{text}");
}
