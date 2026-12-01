//! Cross-process run registry (§14.1 `inspect` / `cancel` beyond one
//! process).
//!
//! Phase 1 kept every piece of run state inside the process that executed the
//! sandbox: `cancel` could only be triggered by Ctrl-C in the same CLI, and
//! `inspect` could only re-read a `run --json` document. This module adds the
//! durable side of the picture:
//!
//! * every executing sandbox publishes a [`RunRecord`] under
//!   `<state>/runs/<id>/record.json`, refreshed by a heartbeat;
//! * any other process can list those records (`nsk ps`) and read one of them
//!   (`nsk inspect --id`);
//! * a cancel is expressed as a *file in the run directory*, which the owning
//!   process observes and executes (`nsk cancel`).
//!
//! ## Why a mailbox instead of a daemon
//!
//! A cancel must be executed by the process that owns the process tree: it
//! holds the supervisor, the job object / cgroup / Seatbelt profile and the
//! only authoritative view of the child. A central daemon would therefore
//! have to delegate right back to the owner (its `kill` would race the
//! owner's own cleanup and could not distinguish "cancel" from "crash"),
//! while adding a second long-lived lifecycle owner to supervise. The mailbox
//! keeps exactly one owner per sandbox and still gives cross-process control.
//!
//! ## Failure semantics
//!
//! Records are written atomically (temp file + rename), so a reader never
//! sees a half-written record. Liveness is heartbeat based: a non-terminal
//! record that has not been refreshed for [`STALE_AFTER`] is reported as
//! [`RunLiveness::Stale`] — its owner died or is frozen, and `nsk cleanup` is
//! the recovery tool. The registry never guesses a process is dead from a
//! pid (pids are reused); the heartbeat is the only liveness signal.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use nsk_core::diagnostic::Diagnostic;
use nsk_core::id::SandboxId;
use nsk_core::result::{ResourceUsage, SandboxStatus};
use nsk_core::state::SandboxState;

/// On-disk record layout version. Records of another version are ignored by
/// readers (never silently misinterpreted).
pub const SCHEMA: u32 = 1;

/// How often the owning process refreshes its record while it runs.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

/// A non-terminal record without a heartbeat for this long is stale.
pub const STALE_AFTER: Duration = Duration::from_secs(5);

/// How often the owner looks for a cancel request (and refreshes state).
pub const CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Default retention of finished records (`nsk cleanup` prunes them).
pub const TERMINAL_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

/// Name of the record file inside a run directory.
pub const RECORD_FILE: &str = "record.json";
/// Name of the cancel request file inside a run directory.
pub const CANCEL_FILE: &str = "cancel.request";

/// Current unix time in milliseconds (records are read across processes, so
/// wall-clock time is the only comparable unit).
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Default state directory: `$NSK_STATE_DIR`, else a per-user location.
///
/// Per-user matters: the records describe — and the mailbox authorises
/// cancelling — processes of exactly one user.
pub fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("NSK_STATE_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("nsk").join("run");
        }
    }
    if let Some(state) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(state).join("nsk").join("run");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("nsk")
            .join("run");
    }
    std::env::temp_dir().join("nsk-run")
}

/// Durable description of one execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRecord {
    /// Layout version ([`SCHEMA`]).
    pub schema: u32,
    pub id: SandboxId,
    /// Pid of the sandboxed program (`0` before the process exists).
    pub pid: u32,
    /// Process that owns the sandbox — the only authority that can cancel or
    /// clean it up. Informational: `cancel` goes through the mailbox, never
    /// through `kill`.
    #[serde(default)]
    pub owner_pid: u32,
    pub provider: String,
    pub state: SandboxState,
    /// Final status, once known.
    pub status: Option<SandboxStatus>,
    pub exit_code: Option<i32>,
    pub created_at_ms: u64,
    /// Last change of any field.
    pub updated_at_ms: u64,
    /// Last refresh by the owner (liveness signal).
    pub heartbeat_ms: u64,
    /// Command summary (executable + args, truncated).
    pub command: String,
    /// Workspace root, when prepared.
    pub workspace: Option<PathBuf>,
    /// A cancel was requested through the mailbox.
    #[serde(default)]
    pub cancel_requested: bool,
    /// Last observed usage (set when the run finished).
    #[serde(default)]
    pub usage: Option<ResourceUsage>,
    #[serde(default)]
    pub diagnostics: Vec<Diagnostic>,
}

impl RunRecord {
    /// Fresh record for a sandbox that is about to start.
    pub fn new(id: SandboxId, provider: impl Into<String>, command: impl Into<String>) -> Self {
        let now = now_ms();
        Self {
            schema: SCHEMA,
            id,
            pid: 0,
            owner_pid: std::process::id(),
            provider: provider.into(),
            state: SandboxState::Starting,
            status: None,
            exit_code: None,
            created_at_ms: now,
            updated_at_ms: now,
            heartbeat_ms: now,
            command: command.into(),
            workspace: None,
            cancel_requested: false,
            usage: None,
            diagnostics: Vec::new(),
        }
    }

    /// Terminal means "no further execution state will be observed".
    pub fn is_terminal(&self) -> bool {
        matches!(self.state, SandboxState::Completed | SandboxState::Failed)
    }

    /// Liveness as seen by a reader at `now_ms`.
    pub fn liveness(&self, now_ms: u64) -> RunLiveness {
        if self.is_terminal() {
            return RunLiveness::Finished;
        }
        if now_ms.saturating_sub(self.heartbeat_ms) > STALE_AFTER.as_millis() as u64 {
            RunLiveness::Stale
        } else {
            RunLiveness::Live
        }
    }
}

/// Classification of a record from a reader's point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunLiveness {
    /// Owner is refreshing the record; the sandbox is (or is becoming) live.
    Live,
    /// The run reached a terminal state.
    Finished,
    /// Non-terminal, but the heartbeat stopped — the owner is gone or frozen.
    Stale,
}

impl RunLiveness {
    pub fn as_str(self) -> &'static str {
        match self {
            RunLiveness::Live => "live",
            RunLiveness::Finished => "finished",
            RunLiveness::Stale => "stale",
        }
    }
}

/// A record plus the reader-side liveness classification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunView {
    pub record: RunRecord,
    pub liveness: RunLiveness,
}

/// Registry failures (`cancel` needs to say *why* it refused).
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error(
        "sandbox {0} is not tracked in the run registry (is it running in another user's session?)"
    )]
    NotFound(SandboxId),
    #[error("sandbox {0} already finished in state {1:?}")]
    Finished(SandboxId, SandboxState),
    #[error(
        "sandbox {0} has a dead owner: no heartbeat for {1} ms — run `nsk cleanup` instead of cancelling"
    )]
    Stale(SandboxId, u64),
    #[error("run registry io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Directory-backed registry: one sub-directory per run.
#[derive(Debug, Clone)]
pub struct RunRegistry {
    dir: PathBuf,
}

impl RunRegistry {
    /// Open (and create) the registry at `dir` with user-only permissions.
    pub fn new(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        ensure_private_dir(&dir)?;
        Ok(Self { dir })
    }

    /// Open the registry at [`default_state_dir`].
    pub fn new_default() -> std::io::Result<Self> {
        Self::new(default_state_dir())
    }

    /// Root directory of the registry (also `$NSK_STATE_DIR`).
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Directory of one run.
    pub fn run_dir(&self, id: &SandboxId) -> PathBuf {
        self.dir.join("runs").join(id.to_string())
    }

    fn record_path(&self, id: &SandboxId) -> PathBuf {
        self.run_dir(id).join(RECORD_FILE)
    }

    fn cancel_path(&self, id: &SandboxId) -> PathBuf {
        self.run_dir(id).join(CANCEL_FILE)
    }

    /// Write (or replace) a record atomically and refresh its timestamps.
    pub fn publish(&self, record: &RunRecord) -> std::io::Result<()> {
        ensure_private_dir(&self.run_dir(&record.id))?;
        let mut record = record.clone();
        let now = now_ms();
        record.updated_at_ms = now;
        record.heartbeat_ms = now;
        let json = serde_json::to_vec_pretty(&record)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.record_path(&record.id), &json)
    }

    /// Load one record (`None` when unknown or written by another schema).
    pub fn load(&self, id: &SandboxId) -> std::io::Result<Option<RunRecord>> {
        match std::fs::read(self.record_path(id)) {
            Ok(bytes) => match serde_json::from_slice::<RunRecord>(&bytes) {
                Ok(record) if record.schema == SCHEMA => Ok(Some(record)),
                Ok(other) => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "run record {} uses schema {} (this build understands {SCHEMA})",
                        id, other.schema
                    ),
                )),
                Err(e) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// All readable records, oldest first. Unreadable/foreign records are
    /// skipped: one corrupt file must not break `ps`.
    pub fn list(&self) -> std::io::Result<Vec<RunView>> {
        let runs = self.dir.join("runs");
        let entries = match std::fs::read_dir(&runs) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let now = now_ms();
        let mut views = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else { continue };
            let Ok(bytes) = std::fs::read(entry.path().join(RECORD_FILE)) else {
                continue;
            };
            let Ok(record) = serde_json::from_slice::<RunRecord>(&bytes) else {
                continue;
            };
            if record.schema != SCHEMA {
                continue;
            }
            views.push(RunView {
                liveness: record.liveness(now),
                record,
            });
        }
        views.sort_by_key(|v| (v.record.created_at_ms, v.record.id));
        Ok(views)
    }

    /// Delete a run directory (record + mailbox).
    pub fn remove(&self, id: &SandboxId) -> std::io::Result<()> {
        match std::fs::remove_dir_all(self.run_dir(id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Drop finished records older than `retention`; returns how many went.
    ///
    /// Also sweeps temp files left behind by a writer that was killed
    /// mid-publish (rename is atomic, but the temp file precedes it).
    pub fn prune_terminal(&self, retention: Duration) -> std::io::Result<usize> {
        let cutoff = now_ms().saturating_sub(retention.as_millis() as u64);
        let mut removed = 0;
        for view in self.list()? {
            sweep_temp_files(&self.run_dir(&view.record.id));
            if view.liveness == RunLiveness::Finished && view.record.updated_at_ms < cutoff {
                self.remove(&view.record.id)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Ask the owner to cancel `id`.
    ///
    /// This only *deposits* the request; the owner performs the cancellation
    /// and publishes the terminal record. Refuses when there is nothing to
    /// cancel or when the owner is not alive, instead of leaving a request
    /// nobody will ever read.
    pub fn request_cancel(&self, id: &SandboxId) -> Result<(), RegistryError> {
        let record = self.load(id)?.ok_or(RegistryError::NotFound(*id))?;
        if record.is_terminal() {
            return Err(RegistryError::Finished(*id, record.state));
        }
        let now = now_ms();
        if record.liveness(now) == RunLiveness::Stale {
            return Err(RegistryError::Stale(
                *id,
                now.saturating_sub(record.heartbeat_ms),
            ));
        }
        let request = serde_json::json!({
            "requested_at_ms": now,
            "requester_pid": std::process::id(),
        });
        let bytes = serde_json::to_vec_pretty(&request)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.cancel_path(id), &bytes)?;
        Ok(())
    }

    /// Has a cancel been requested for `id`? (Owner side of the mailbox.)
    pub fn cancel_requested(&self, id: &SandboxId) -> bool {
        self.cancel_path(id).exists()
    }

    /// Poll until the record is terminal, the owner disappears, or `timeout`
    /// elapses. Returns the last observation (never blocks longer than the
    /// timeout, never spins without sleeping).
    pub async fn wait_terminal(
        &self,
        id: &SandboxId,
        timeout: Duration,
    ) -> Result<Option<RunRecord>, RegistryError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(record) = self.load(id)? {
                if record.is_terminal() {
                    return Ok(Some(record));
                }
                if record.liveness(now_ms()) == RunLiveness::Stale {
                    return Err(RegistryError::Stale(
                        *id,
                        now_ms().saturating_sub(record.heartbeat_ms),
                    ));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
            tokio::time::sleep(CONTROL_POLL_INTERVAL).await;
        }
    }
}

/// Remove `.<name>.<pid>.<seq>.tmp` leftovers in one run directory.
fn sweep_temp_files(run_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(run_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') && name.ends_with(".tmp") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Create `dir` (and parents) readable/writable by the current user only.
fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Write via a sibling temp file + rename: readers see either the old or the
/// new content, never a partial write.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let tmp = path.with_file_name(format!(
        ".{}.{}.{seq}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("record"),
        std::process::id()
    ));
    std::fs::write(&tmp, bytes)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn registry() -> (tempfile::TempDir, RunRegistry) {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = RunRegistry::new(dir.path().join("state")).expect("registry");
        (dir, reg)
    }

    #[test]
    fn publish_load_and_list_roundtrip() {
        let (_tmp, reg) = registry();
        let id = SandboxId::new();
        let mut record = RunRecord::new(id, "mock", "/bin/sleep 30");
        record.state = SandboxState::Running;
        record.workspace = Some(PathBuf::from("/tmp/ws"));
        reg.publish(&record).expect("publish");

        let loaded = reg.load(&id).expect("load").expect("record");
        assert_eq!(loaded.id, id);
        assert_eq!(loaded.state, SandboxState::Running);
        assert_eq!(loaded.owner_pid, std::process::id());
        assert_eq!(loaded.pid, 0, "no program pid before the process exists");
        assert!(loaded.heartbeat_ms >= loaded.created_at_ms);

        let views = reg.list().expect("list");
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].liveness, RunLiveness::Live);
        assert_eq!(views[0].record.command, "/bin/sleep 30");
    }

    #[test]
    fn unknown_and_removed_records_are_absent() {
        let (_tmp, reg) = registry();
        let id = SandboxId::new();
        assert!(reg.load(&id).expect("load").is_none());
        reg.publish(&RunRecord::new(id, "mock", "x")).expect("pub");
        assert!(reg.load(&id).unwrap().is_some());
        reg.remove(&id).expect("remove");
        assert!(reg.load(&id).unwrap().is_none());
        // Removing twice is idempotent.
        reg.remove(&id).expect("remove twice");
    }

    #[test]
    fn liveness_classifies_heartbeat_age() {
        let mut record = RunRecord::new(SandboxId::new(), "mock", "x");
        let start = record.heartbeat_ms;
        assert_eq!(record.liveness(start), RunLiveness::Live);
        assert_eq!(
            record.liveness(start + STALE_AFTER.as_millis() as u64),
            RunLiveness::Live
        );
        assert_eq!(
            record.liveness(start + STALE_AFTER.as_millis() as u64 + 1),
            RunLiveness::Stale
        );
        record.state = SandboxState::Completed;
        assert_eq!(record.liveness(start + 10_000_000), RunLiveness::Finished);
    }

    #[test]
    fn cancel_refuses_finished_and_stale_records() {
        let (_tmp, reg) = registry();

        let done = SandboxId::new();
        let mut record = RunRecord::new(done, "mock", "x");
        record.state = SandboxState::Completed;
        reg.publish(&record).expect("pub");
        assert!(matches!(
            reg.request_cancel(&done),
            Err(RegistryError::Finished(..))
        ));

        let stale = SandboxId::new();
        let mut record = RunRecord::new(stale, "mock", "x");
        record.heartbeat_ms = now_ms().saturating_sub(60_000);
        reg.publish(&record).expect("pub");
        // publish refreshes the heartbeat, so rewind it afterwards.
        let mut stored = reg.load(&stale).unwrap().unwrap();
        stored.heartbeat_ms = now_ms().saturating_sub(60_000);
        std::fs::write(
            reg.record_path(&stale),
            serde_json::to_vec(&stored).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            reg.request_cancel(&stale),
            Err(RegistryError::Stale(..))
        ));

        let unknown = SandboxId::new();
        assert!(matches!(
            reg.request_cancel(&unknown),
            Err(RegistryError::NotFound(_))
        ));
    }

    #[test]
    fn cancel_request_roundtrip() {
        let (_tmp, reg) = registry();
        let id = SandboxId::new();
        reg.publish(&RunRecord::new(id, "mock", "x")).expect("pub");
        assert!(!reg.cancel_requested(&id));
        reg.request_cancel(&id).expect("request");
        assert!(reg.cancel_requested(&id));
        // Requesting twice is harmless (idempotent deposit).
        reg.request_cancel(&id).expect("request twice");
    }

    #[test]
    fn prune_keeps_live_and_recent_terminal_records() {
        let (_tmp, reg) = registry();
        let live = SandboxId::new();
        reg.publish(&RunRecord::new(live, "mock", "live")).unwrap();

        let recent = SandboxId::new();
        let mut record = RunRecord::new(recent, "mock", "recent");
        record.state = SandboxState::Completed;
        reg.publish(&record).unwrap();

        let old = SandboxId::new();
        let mut record = RunRecord::new(old, "mock", "old");
        record.state = SandboxState::Completed;
        reg.publish(&record).unwrap();
        let mut stored = reg.load(&old).unwrap().unwrap();
        stored.updated_at_ms = now_ms().saturating_sub(48 * 60 * 60 * 1000);
        std::fs::write(reg.record_path(&old), serde_json::to_vec(&stored).unwrap()).unwrap();

        let removed = reg.prune_terminal(TERMINAL_RETENTION).expect("prune");
        assert_eq!(removed, 1);
        assert!(reg.load(&old).unwrap().is_none());
        assert!(reg.load(&recent).unwrap().is_some());
        assert!(reg.load(&live).unwrap().is_some());
    }

    #[test]
    fn foreign_schema_is_rejected_not_misread() {
        let (_tmp, reg) = registry();
        let id = SandboxId::new();
        let mut record = RunRecord::new(id, "mock", "x");
        record.schema = SCHEMA + 1;
        let dir = reg.run_dir(&id);
        ensure_private_dir(&dir).unwrap();
        std::fs::write(dir.join(RECORD_FILE), serde_json::to_vec(&record).unwrap()).unwrap();
        assert!(reg.load(&id).is_err());
        // And `list` skips it instead of failing everything.
        assert!(reg.list().unwrap().is_empty());
    }

    #[test]
    fn corrupt_record_is_skipped_by_list() {
        let (_tmp, reg) = registry();
        let id = SandboxId::new();
        let dir = reg.run_dir(&id);
        ensure_private_dir(&dir).unwrap();
        std::fs::write(dir.join(RECORD_FILE), b"{ not json").unwrap();
        assert!(reg.list().unwrap().is_empty());
        assert!(reg.load(&id).is_err());
    }

    #[tokio::test]
    async fn wait_terminal_returns_when_record_completes() {
        let (_tmp, reg) = registry();
        let id = SandboxId::new();
        let mut record = RunRecord::new(id, "mock", "x");
        record.state = SandboxState::Running;
        reg.publish(&record).unwrap();

        let writer = reg.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut done = RunRecord::new(id, "mock", "x");
            done.state = SandboxState::Completed;
            done.status = Some(SandboxStatus::Cancelled);
            writer.publish(&done).unwrap();
        });
        let found = reg
            .wait_terminal(&id, Duration::from_secs(5))
            .await
            .expect("wait")
            .expect("terminal record");
        assert_eq!(found.status, Some(SandboxStatus::Cancelled));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn wait_terminal_times_out_without_blocking_forever() {
        let (_tmp, reg) = registry();
        let id = SandboxId::new();
        reg.publish(&RunRecord::new(id, "mock", "x")).unwrap();
        let started = std::time::Instant::now();
        let result = reg
            .wait_terminal(&id, Duration::from_millis(400))
            .await
            .expect("wait");
        assert!(result.is_none());
        assert!(started.elapsed() >= Duration::from_millis(350));
    }

    #[cfg(unix)]
    #[test]
    fn state_directory_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let reg = RunRegistry::new(dir.path().join("state")).unwrap();
        let mode = std::fs::metadata(reg.dir()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let id = SandboxId::new();
        reg.publish(&RunRecord::new(id, "mock", "x")).unwrap();
        let run_mode = std::fs::metadata(reg.run_dir(&id))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(run_mode & 0o777, 0o700);
    }
}
