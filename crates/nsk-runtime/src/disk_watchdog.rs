//! Workspace disk-usage watchdog (§7.4 evidence, §6.4 mechanism ladder).
//!
//! No mainstream platform offers a *hard* per-directory quota that an
//! unprivileged process can install (see
//! `docs/disk-quota-evaluation.md`): Linux project quotas need a
//! `prjquota`-enabled filesystem plus `CAP_SYS_ADMIN`, NTFS quotas are
//! per-volume/per-user and need administrator rights, APFS quotas are
//! per-volume. The only portable mechanism is therefore reactive: sample the
//! workspace size and kill the process tree when it exceeds the limit.
//!
//! The watchdog is deliberately honest about what it is:
//!
//! * it **samples** — the overshoot upper bound is
//!   `sampling interval × write rate`, reported as a degraded limit
//!   (`NSK4001`) by the policy engine;
//! * it never guesses the cause — the `disk_limit_hits` counter is the
//!   evidence that turns a provider kill into `DiskLimitExceeded` (§7.4);
//! * it is bounded — one pass walks at most [`MAX_SCAN_ENTRIES`] entries and
//!   the interval backs off with the measured scan cost, so a huge
//!   user-provided root cannot turn it into a filesystem crawler.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nsk_core::diagnostic::{Diagnostic, codes};
use nsk_core::event::{LimitType, SandboxEvent};
use nsk_provider::traits::{RunningSandbox, SandboxProvider};
use tracing::{debug, warn};

use crate::registry::SandboxEntry;

/// Maximum directory entries examined per pass. Beyond this the pass is
/// reported as incomplete (an underestimate is recorded, never a false kill).
pub const MAX_SCAN_ENTRIES: usize = 50_000;

/// Never sample more often than this (cheap on small workspaces, and the
/// per-pass cost is already bounded).
pub const MIN_INTERVAL: Duration = Duration::from_millis(200);
/// Upper bound on the sampling interval.
pub const MAX_INTERVAL: Duration = Duration::from_secs(2);
/// Interval cap while the workspace is close to the limit.
pub const NEAR_LIMIT_MAX_INTERVAL: Duration = Duration::from_millis(500);
/// "Close to the limit" threshold (percent of the configured limit).
pub const NEAR_LIMIT_PERCENT: u64 = 80;

/// One size observation of the workspace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskSample {
    /// Sum of regular-file sizes (bytes).
    pub bytes: u64,
    /// Directory entries examined.
    pub entries: usize,
    /// False when the entry budget was exhausted before the tree ended.
    pub complete: bool,
}

/// Evidence collected by the watchdog for one sandbox.
#[derive(Debug, Default)]
pub struct DiskEvidence {
    limit_hits: AtomicU64,
    peak_bytes: AtomicU64,
    incomplete_scans: AtomicU64,
}

impl DiskEvidence {
    /// Number of samples that observed the workspace above the limit.
    pub fn limit_hits(&self) -> u64 {
        self.limit_hits.load(Ordering::Relaxed)
    }

    /// Largest observed workspace size (`None` when nothing was sampled).
    pub fn peak_bytes(&self) -> Option<u64> {
        match self.peak_bytes.load(Ordering::Relaxed) {
            0 => None,
            n => Some(n),
        }
    }

    /// Passes that hit the entry budget (`Some(0)` is normal).
    pub fn incomplete_scans(&self) -> u64 {
        self.incomplete_scans.load(Ordering::Relaxed)
    }

    fn observe(&self, sample: &DiskSample) {
        self.peak_bytes.fetch_max(sample.bytes, Ordering::Relaxed);
        if !sample.complete {
            self.incomplete_scans.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Walk `root` and sum regular-file sizes without following symlinks.
///
/// Missing sub-directories and unreadable entries are skipped — a file that
/// disappears while the program runs must not abort enforcement; the size is
/// simply what this pass could observe.
pub fn scan_workspace(root: &Path, max_entries: usize) -> std::io::Result<DiskSample> {
    // A missing root is a hard stop (there is nothing left to enforce on);
    // disappearing *sub*-directories are tolerated below.
    let meta = std::fs::symlink_metadata(root)?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            format!("workspace root {} is not a directory", root.display()),
        ));
    }
    let mut sample = DiskSample {
        bytes: 0,
        entries: 0,
        complete: true,
    };
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                // Permission errors are not fatal: report the directory as
                // not fully observed rather than aborting the watchdog.
                debug!(dir = %dir.display(), error = %e, "disk watchdog: directory unreadable");
                sample.complete = false;
                continue;
            }
        };
        for entry in entries {
            if sample.entries >= max_entries {
                sample.complete = false;
                return Ok(sample);
            }
            let Ok(entry) = entry else { continue };
            sample.entries += 1;
            // `symlink_metadata` never follows links, so a symlink cycle
            // cannot trap the scan.
            let Ok(meta) = entry.metadata() else { continue };
            let file_type = meta.file_type();
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                sample.bytes = sample.bytes.saturating_add(meta.len());
            }
            // Anything else (symlinks, sockets, devices) is not workspace
            // payload and is skipped.
        }
    }
    Ok(sample)
}

/// Next sampling interval: back off with the measured scan cost, tighten when
/// the workspace approaches the limit.
pub fn next_interval(scan_cost: Duration, used: u64, limit_bytes: u64) -> Duration {
    let near_limit = limit_bytes > 0
        && used.saturating_mul(100) >= limit_bytes.saturating_mul(NEAR_LIMIT_PERCENT);
    if near_limit {
        scan_cost
            .saturating_mul(2)
            .clamp(MIN_INTERVAL, NEAR_LIMIT_MAX_INTERVAL)
    } else {
        scan_cost
            .saturating_mul(4)
            .clamp(MIN_INTERVAL, MAX_INTERVAL)
    }
}

/// Arm the watchdog for a running sandbox and return its evidence handle.
///
/// The task self-terminates when the process finishes or when it has killed
/// the tree once — there is no handle to hold and nothing to leak.
pub(crate) fn arm(
    entry: Arc<SandboxEntry>,
    provider: Arc<dyn SandboxProvider>,
    running: RunningSandbox,
    root: PathBuf,
    limit_bytes: u64,
) -> Arc<DiskEvidence> {
    let evidence = Arc::new(DiskEvidence::default());
    let task_evidence = evidence.clone();
    tokio::spawn(async move {
        let mut interval = MIN_INTERVAL;
        loop {
            tokio::time::sleep(interval).await;
            if running.process.is_finished() {
                debug!("disk watchdog: process finished, stopping");
                return;
            }
            let started = Instant::now();
            let sample = match scan_workspace(&root, MAX_SCAN_ENTRIES) {
                Ok(s) => s,
                Err(e) => {
                    // The root itself is gone: nothing to enforce on.
                    debug!(error = %e, "disk watchdog: workspace scan failed");
                    return;
                }
            };
            let cost = started.elapsed();
            task_evidence.observe(&sample);

            if sample.bytes > limit_bytes {
                task_evidence.limit_hits.fetch_add(1, Ordering::Relaxed);
                warn!(
                    id = %entry.id,
                    used = sample.bytes,
                    limit = limit_bytes,
                    complete = sample.complete,
                    "disk watchdog: workspace limit exceeded — killing process tree"
                );
                entry.push_diagnostics(vec![Diagnostic::warning(
                    codes::DISK_LIMIT_HIT,
                    format!(
                        "workspace usage {} B exceeded the {} B limit; process tree killed (reactive enforcement)",
                        sample.bytes, limit_bytes
                    ),
                )]);
                entry.emit(SandboxEvent::LimitExceeded(LimitType::Disk));
                // Provider kill → the outcome is `Terminated(External)`; the
                // policy engine's status derivation reads `disk_limit_hits`
                // as the evidence behind it (§7.4).
                if let Err(e) = provider.terminate(&running).await {
                    warn!(id = %entry.id, error = %e, "disk watchdog: terminate failed");
                }
                return;
            }

            interval = next_interval(cost, sample.bytes, limit_bytes);
        }
    });
    evidence
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, bytes: usize) {
        std::fs::write(path, vec![b'x'; bytes]).expect("write");
    }

    #[test]
    fn scan_sums_nested_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(&dir.path().join("a.bin"), 100);
        let nested = dir.path().join("sub");
        std::fs::create_dir(&nested).expect("mkdir");
        write(&nested.join("b.bin"), 250);
        let sample = scan_workspace(dir.path(), MAX_SCAN_ENTRIES).expect("scan");
        assert_eq!(sample.bytes, 350);
        assert!(sample.complete);
        assert!(sample.entries >= 3);
    }

    #[test]
    fn scan_does_not_follow_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("outside");
        write(&outside.path().join("big.bin"), 4096);
        // A symlink to a directory must not be traversed (cycle safety), and
        // a symlink to a file must not be counted as workspace payload.
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link-dir")).expect("symlink");
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path().join("big.bin"), dir.path().join("link-file"))
            .expect("symlink");
        let sample = scan_workspace(dir.path(), MAX_SCAN_ENTRIES).expect("scan");
        assert_eq!(sample.bytes, 0);
    }

    #[test]
    fn scan_reports_incomplete_when_budget_exhausted() {
        let dir = tempfile::tempdir().expect("tempdir");
        for i in 0..10 {
            write(&dir.path().join(format!("f{i}.bin")), 1);
        }
        let sample = scan_workspace(dir.path(), 4).expect("scan");
        assert!(!sample.complete);
        assert!(sample.entries <= 5);
        // Budget exhaustion is an underestimate, never a phantom size.
        assert!(sample.bytes <= 10);
    }

    #[test]
    fn missing_root_terminates_scan() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gone = dir.path().join("nope");
        let err = scan_workspace(&gone, MAX_SCAN_ENTRIES).expect_err("missing root");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn interval_tightens_near_the_limit() {
        // Cheap scan, far from the limit → 4× cost clamped to the minimum.
        assert_eq!(
            next_interval(Duration::from_micros(10), 0, 1024),
            MIN_INTERVAL
        );
        // Expensive scan, far from the limit → backs off (capped).
        assert_eq!(
            next_interval(Duration::from_millis(900), 10, 1024),
            MAX_INTERVAL
        );
        // Near the limit the cap is tighter than the normal maximum.
        assert_eq!(
            next_interval(Duration::from_millis(900), 900, 1024),
            NEAR_LIMIT_MAX_INTERVAL
        );
        // 80% counts as near the limit, just below it does not
        // (1024 × 80% = 819.2 → 820 bytes is the first near value).
        assert_eq!(
            next_interval(Duration::from_millis(900), 820, 1024),
            NEAR_LIMIT_MAX_INTERVAL
        );
        assert_eq!(
            next_interval(Duration::from_millis(900), 819, 1024),
            MAX_INTERVAL
        );
    }

    #[test]
    fn evidence_keeps_peak_and_counts() {
        let ev = DiskEvidence::default();
        assert_eq!(ev.peak_bytes(), None);
        assert_eq!(ev.limit_hits(), 0);
        ev.observe(&DiskSample {
            bytes: 10,
            entries: 1,
            complete: true,
        });
        ev.observe(&DiskSample {
            bytes: 5,
            entries: 1,
            complete: false,
        });
        assert_eq!(ev.peak_bytes(), Some(10));
        assert_eq!(ev.incomplete_scans(), 1);
        ev.limit_hits.fetch_add(2, Ordering::Relaxed);
        assert_eq!(ev.limit_hits(), 2);
    }
}
