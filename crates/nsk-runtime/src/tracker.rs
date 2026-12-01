//! Owner side of the run registry: publish a durable record for a sandbox,
//! keep it fresh, and execute cancel requests deposited by other processes.
//!
//! Exactly one tracker exists per *started* sandbox, in the process that owns
//! the child. It is deliberately not part of the public API: callers that
//! want cross-process control configure a [`RunRegistry`](crate::RunRegistry)
//! on the runtime builder and get this behaviour for free.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nsk_core::diagnostic::{Diagnostic, codes};
use nsk_core::id::SandboxId;
use nsk_core::spec::SandboxSpec;
use nsk_core::state::SandboxState;
use tracing::{debug, info, warn};

use crate::lifecycle;
use crate::registry::SandboxEntry;
use crate::run_registry::{
    CONTROL_POLL_INTERVAL, HEARTBEAT_INTERVAL, RunRecord, RunRegistry, TERMINAL_RETENTION, now_ms,
};

/// Longest command summary kept in a record (records are meant to be read by
/// humans in `nsk ps`, not to reproduce a full argv).
const COMMAND_LIMIT: usize = 160;

/// Owner-side publication handle for one sandbox.
#[derive(Debug)]
pub struct RunTracker {
    registry: Arc<RunRegistry>,
    id: SandboxId,
    provider: String,
    command: String,
    created_at_ms: u64,
    cancel_requested: AtomicBool,
    stopped: AtomicBool,
    /// Serialises the final record against an in-flight heartbeat, so a
    /// terminal record can never be overwritten by a stale "still running"
    /// one (the loop re-checks `stopped` while holding it).
    write_lock: Mutex<()>,
}

impl RunTracker {
    /// Publish the first record and start the control loop.
    pub(crate) fn begin(
        entry: &Arc<SandboxEntry>,
        registry: Arc<RunRegistry>,
        provider: &str,
    ) -> Arc<Self> {
        // Finished records are pruned once per start — cheap, and keeps the
        // registry from growing without the user ever running `cleanup`.
        if let Err(e) = registry.prune_terminal(TERMINAL_RETENTION) {
            debug!(error = %e, "run registry: prune failed");
        }

        let command =
            command_summary(&entry.spec.lock().unwrap_or_else(|p| p.into_inner()).clone());
        let tracker = Arc::new(Self {
            registry,
            id: entry.id,
            provider: provider.to_string(),
            command,
            created_at_ms: now_ms(),
            cancel_requested: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            write_lock: Mutex::new(()),
        });
        if let Err(e) = tracker.write(entry, None) {
            // A registry that cannot be written must not break execution:
            // the sandbox still runs, it is only invisible to `ps`.
            warn!(id = %entry.id, error = %e, "run registry: publish failed");
        }
        let loop_entry = entry.clone();
        let loop_tracker = tracker.clone();
        tokio::spawn(async move { control_loop(loop_entry, loop_tracker).await });
        tracker
    }

    /// Publish the terminal record and stop the control loop (idempotent).
    ///
    /// Called by the lifecycle driver as soon as the result is known — a
    /// process that exits right after `wait()` must not leave a "running"
    /// record behind.
    pub(crate) fn finalize(
        &self,
        entry: &SandboxEntry,
        result: Option<&nsk_core::result::SandboxResult>,
    ) {
        self.stopped.store(true, Ordering::SeqCst);
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Err(e) = self.write(entry, result) {
            debug!(id = %entry.id, error = %e, "run registry: final publish failed");
        }
    }

    /// Heartbeat publish; returns false when the tracker was finalized while
    /// waiting for the write lock (the loop must then stop).
    pub(crate) fn heartbeat(&self, entry: &SandboxEntry) -> bool {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.stopped.load(Ordering::SeqCst) {
            return false;
        }
        if let Err(e) = self.write(entry, None) {
            debug!(id = %entry.id, error = %e, "run registry: heartbeat publish failed");
        }
        true
    }

    /// Build and atomically store the current record.
    fn write(
        &self,
        entry: &SandboxEntry,
        result: Option<&nsk_core::result::SandboxResult>,
    ) -> std::io::Result<()> {
        let record = self.record(entry, result);
        self.registry.publish(&record)
    }

    fn record(
        &self,
        entry: &SandboxEntry,
        result_override: Option<&nsk_core::result::SandboxResult>,
    ) -> RunRecord {
        let stored = entry.result_rx().borrow().clone();
        let result = result_override.or(stored.as_deref());
        let pid = entry
            .running
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|r| r.process.pid())
            .unwrap_or(0);
        let workspace = entry
            .workspace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|w| w.root.clone());
        let usage = entry
            .last_usage
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .or_else(|| result.map(|r| r.resource_usage.clone()));
        let now = now_ms();
        RunRecord {
            schema: crate::run_registry::SCHEMA,
            id: self.id,
            pid,
            owner_pid: std::process::id(),
            provider: self.provider.clone(),
            state: entry.state(),
            status: result.map(|r| r.status),
            exit_code: result.and_then(|r| r.exit_info).and_then(|e| e.exit_code),
            created_at_ms: self.created_at_ms,
            updated_at_ms: now,
            heartbeat_ms: now,
            command: self.command.clone(),
            workspace,
            cancel_requested: self.cancel_requested.load(Ordering::Relaxed),
            usage,
            diagnostics: entry.snapshot_diagnostics(),
        }
    }
}

/// Poll for cancel requests, refresh the heartbeat and publish state changes.
async fn control_loop(entry: Arc<SandboxEntry>, tracker: Arc<RunTracker>) {
    let mut last_state = entry.state();
    let mut last_publish = Instant::now();
    loop {
        tokio::time::sleep(CONTROL_POLL_INTERVAL).await;

        // Cancel request from another process: the owner performs it through
        // the normal lifecycle path (same semantics as a local `cancel()`).
        if tracker.registry.cancel_requested(&tracker.id)
            && !tracker.cancel_requested.swap(true, Ordering::SeqCst)
        {
            info!(id = %entry.id, "cancel requested through the run registry");
            entry.push_diagnostics(vec![Diagnostic::info(
                codes::CANCEL_REQUESTED,
                "cancel requested through the run registry (cross-process)",
            )]);
            lifecycle::cancel(&entry);
        }

        let state = entry.state();
        let terminal = matches!(state, SandboxState::Completed | SandboxState::Failed);
        if terminal
            || tracker.stopped.load(Ordering::SeqCst)
            || state != last_state
            || last_publish.elapsed() >= HEARTBEAT_INTERVAL
        {
            if !tracker.heartbeat(&entry) {
                return;
            }
            last_publish = Instant::now();
            last_state = state;
        }
        if terminal {
            return;
        }
    }
}

/// `executable arg1 arg2`, truncated on a character boundary.
fn command_summary(spec: &Option<SandboxSpec>) -> String {
    let Some(spec) = spec else {
        return String::new();
    };
    let mut text = spec.command.executable.display().to_string();
    for arg in &spec.command.args {
        if text.len() >= COMMAND_LIMIT {
            break;
        }
        text.push(' ');
        text.push_str(&arg.to_string_lossy());
    }
    if text.chars().count() > COMMAND_LIMIT {
        let mut clipped: String = text.chars().take(COMMAND_LIMIT).collect();
        clipped.push('…');
        return clipped;
    }
    text
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use nsk_core::spec::CommandSpec;

    #[test]
    fn command_summary_joins_and_truncates() {
        let spec = SandboxSpec::new(CommandSpec::new("/bin/sleep").arg("30"));
        assert_eq!(command_summary(&Some(spec)), "/bin/sleep 30");

        let long = "x".repeat(COMMAND_LIMIT * 2);
        let spec = SandboxSpec::new(CommandSpec::new("/bin/echo").arg(long));
        let summary = command_summary(&Some(spec));
        assert!(summary.chars().count() <= COMMAND_LIMIT + 1, "{summary}");
        assert!(summary.ends_with('…'));

        assert_eq!(command_summary(&None), "");
    }
}
