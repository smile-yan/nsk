//! Reactive enforcement watchdogs for the macOS provider (§7.2/§7.4).
//!
//! macOS has no preventive per-process-tree memory or process-count
//! mechanism (no cgroups, no Job Objects; `RLIMIT_AS`/`RLIMIT_NPROC` are
//! unusable — see `docs/macos-provider.md`). The provider therefore offers
//! *reactive* enforcement: a watcher observes the sandbox tree and kills it
//! when a limit is exceeded. That has an enforcement window (overshoot) — it
//! is recorded honestly in the applied policy (`RESOURCE_LIMIT_DEGRADED`)
//! and in the capability report (`memory_watchdog` / `process_watchdog`).
//!
//! ## Enforcement window (why this is event-driven)
//!
//! A reactive mechanism is only as tight as its reaction. The original
//! implementation slept 150 ms, then enumerated *every* pid on the host and
//! summed footprints; a kill request additionally entered the supervisor's
//! SIGTERM → 500 ms grace → SIGKILL escalation. Worst case that is ~650 ms
//! of unopposed growth, and shortening the sleep alone is not an option
//! because each iteration costs a pid-space scan.
//!
//! Two changes bound the window ([`events`] has the mechanism details):
//!
//! 1. **Membership is event-driven**: `EVFILT_PROC` + `NOTE_FORK`/`NOTE_EXIT`
//!    on the leader and every discovered descendant. A fork is seen within
//!    ~0.5 ms, so the process-count limit is decided on the event instead
//!    of on a timer.
//! 2. **The kill has no grace period**: a workload that already breached a
//!    hard limit is SIGKILLed immediately (that is what the limit means);
//!    the supervisor is told afterwards for bookkeeping. Nothing is
//!    requested that a breaching workload would need to cooperate with.
//!
//! Memory has no kqueue filter, so it keeps a timer — but an adaptive one:
//! [`WatchdogConfig::sample_interval`] (10 ms) while headroom is large,
//! [`WatchdogConfig::near_limit_sample_interval`] (3 ms) once usage is
//! within 25 % of the limit or the observed growth rate says the limit is
//! closer than four coarse intervals — and always while the process is
//! younger than [`WatchdogConfig::startup_window`]. Hosts where the event source cannot be
//! established fall back to the polling loop and keep enforcing at the old
//! granularity.
//!
//! Evidence discipline (§7.4): a watchdog kill is only reported as a limit
//! event when the watchdog itself confirmed the exceedance — the counters in
//! [`WatchdogEvidence`] are the single source for `oom_events` /
//! `pids_limit_hits` in the collected usage.

mod events;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tracing::{debug, error, info, warn};

use crate::terminate::{TerminateKind, kill_group_now};

/// Usage at or above this share of the limit switches to the fine sampling
/// interval (75 % — 25 % headroom).
const NEAR_LIMIT_PERCENT: u64 = 75;

/// Confirmed watchdog events, merged into `ResourceUsage` on collect.
#[derive(Debug, Default)]
pub struct WatchdogEvidence {
    /// Confirmed memory-limit kills (maps to `oom_events`).
    pub memory_kills: AtomicU64,
    /// Confirmed process-limit kills (maps to `pids_limit_hits`).
    pub process_kills: AtomicU64,
    /// Peak observed memory (bytes; physical footprint), if any.
    pub peak_memory: AtomicU64,
    /// Peak observed process count of the sandbox tree (leader included).
    pub peak_processes: AtomicU64,
}

impl WatchdogEvidence {
    pub fn snapshot(&self) -> (Option<u64>, Option<u64>, Option<u64>) {
        let mem = self.memory_kills.load(Ordering::SeqCst);
        let pids = self.process_kills.load(Ordering::SeqCst);
        let peak = self.peak_memory.load(Ordering::SeqCst);
        (
            (mem > 0).then_some(mem),
            (pids > 0).then_some(pids),
            (peak > 0).then_some(peak),
        )
    }

    /// Highest process count the watchdog observed (`None` = never sampled).
    ///
    /// The overshoot of a reactive process limit is exactly this value minus
    /// the limit, which is what the acceptance test asserts against.
    pub fn peak_processes(&self) -> Option<u64> {
        let peak = self.peak_processes.load(Ordering::SeqCst);
        (peak > 0).then_some(peak)
    }
}

/// One watchdog configuration; `None` = not armed.
#[derive(Debug, Clone, Copy)]
pub struct WatchdogLimits {
    /// Memory limit in bytes (physical footprint, cgroup `memory.current`
    /// semantics closest available on macOS).
    pub memory_bytes: Option<u64>,
    /// Max processes in the sandbox process group (including the leader).
    pub max_processes: Option<u32>,
}

impl WatchdogLimits {
    pub fn is_armed(&self) -> bool {
        self.memory_bytes.is_some() || self.max_processes.is_some()
    }
}

/// Current physical footprint of a process (bytes), `None` when the pid is
/// gone (or the process is fully reaped).
///
/// SAFETY: `proc_pid_rusage` fills a caller-provided `rusage_info_v0`
/// buffer; no allocation, no retained pointers.
fn resident_footprint(pid: u32) -> Option<u64> {
    use libc::{RUSAGE_INFO_V0, rusage_info_v0};
    // SAFETY: FFI with a valid pid and an aligned, zeroed buffer of the
    // documented flavor size; the call does not retain the pointer.
    unsafe {
        let mut info: rusage_info_v0 = std::mem::zeroed();
        let rc = libc::proc_pid_rusage(
            pid as libc::c_int,
            RUSAGE_INFO_V0,
            &mut info as *mut rusage_info_v0 as *mut libc::rusage_info_t,
        );
        if rc == 0 {
            // Physical footprint is the closest analog to cgroup
            // memory.current (includes compressed pages).
            Some(info.ri_phys_footprint)
        } else {
            None
        }
    }
}

/// The sandbox process group: pids whose pgid equals the sandbox leader's
/// pgid. The group id equals the leader's pid (the supervisor spawns the
/// child as process-group leader).
///
/// This full scan is the *fallback* path and the reconcile source for the
/// event-driven watcher; scanning the whole pid space on every tick is what
/// made a short poll interval unaffordable.
fn group_members(pgid: u32) -> Option<Vec<u32>> {
    // 20k pids is far above any macOS pid_limit default; sized once.
    const MAX_PIDS: usize = 20_000;
    let mut buf = vec![0 as libc::pid_t; MAX_PIDS];
    // SAFETY: buffer is writable for the returned count; the API never
    // retains the pointer.
    let n = unsafe { libc::proc_listallpids(buf.as_mut_ptr().cast(), MAX_PIDS as libc::c_int) };
    if n <= 0 {
        return None;
    }
    let mut members = Vec::new();
    for pid in buf.iter().take(n as usize) {
        if *pid <= 0 {
            continue;
        }
        // SAFETY: getpgid on a live pid; ESRCH handled via Ok/Err.
        let g = unsafe { libc::getpgid(*pid) };
        if g == pgid as libc::pid_t {
            members.push(*pid as u32);
        }
    }
    Some(members)
}

/// Aggregate physical footprint over a set of pids (cgroup memory.current
/// analog: sum over the tree). Pids that vanished mid-observation count 0.
fn aggregate_footprint<'a>(pids: impl IntoIterator<Item = &'a u32>) -> u64 {
    pids.into_iter()
        .filter_map(|pid| resident_footprint(*pid))
        .sum()
}

/// Configuration for the watchdog.
#[derive(Debug, Clone, Copy)]
pub struct WatchdogConfig {
    /// Memory sampling interval while usage is far from the limit and the
    /// growth rate is known to be slow.
    pub sample_interval: Duration,
    /// Memory sampling interval once usage is within 25 % of the limit.
    /// This is the dominant term of the memory-overshoot window.
    pub near_limit_sample_interval: Duration,
    /// Every sandbox is sampled at [`Self::near_limit_sample_interval`] for
    /// this long after spawn.
    ///
    /// A workload's startup burst is invisible to rate-based adaptation: the
    /// first samples show "no growth" simply because the process is still
    /// initialising, and a coarse interval right after that lets a fast
    /// allocator cross the limit unobserved (measured: a 5 GB/s allocator
    /// overshoots a 96 MiB limit by ~90 MiB with a 25 ms interval). Sampling
    /// finely while the process is young costs ~40 samples and removes it.
    pub startup_window: Duration,
    /// How often the event-driven member set is reconciled against a full
    /// group scan (covers events lost to a fork+exit race, `EV_ERROR`, or a
    /// `setpgid` that moved a process out of the group).
    pub reconcile_interval: Duration,
    /// Poll interval of the fallback watchdog (hosts without kqueue).
    /// Enforcement window ≈ interval + kill latency.
    pub interval: Duration,
    /// Hard lifetime cap for the watchdog thread (backstop against leaks).
    pub max_lifetime: Duration,
    /// Force the polling fallback even though kqueue works. Operational
    /// escape hatch, and the only way to exercise the fallback on a host
    /// where the event source is healthy.
    pub prefer_polling: bool,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            sample_interval: Duration::from_millis(10),
            near_limit_sample_interval: Duration::from_millis(3),
            startup_window: Duration::from_millis(200),
            reconcile_interval: Duration::from_secs(1),
            interval: Duration::from_millis(150),
            max_lifetime: Duration::from_secs(3600),
            prefer_polling: false,
        }
    }
}

impl WatchdogConfig {
    /// Sampling interval for the current usage (adaptive).
    ///
    /// Three rules, all needed:
    ///
    /// * at or above [`NEAR_LIMIT_PERCENT`] of the limit the fine interval
    ///   applies regardless of the growth rate;
    /// * while the growth rate is still unknown (first sample) the fine
    ///   interval applies: a workload can cross the whole limit within one
    ///   coarse interval before there is any rate to reason about;
    /// * once a rate is known, sample at least four times inside the
    ///   predicted time-to-limit, clamped to
    ///   [`near_limit_sample_interval`](Self::near_limit_sample_interval) …
    ///   [`sample_interval`](Self::sample_interval).
    ///
    /// Measured effect (96 MiB limit, multi-GB/s allocator): coarse interval
    /// only → 339 MiB peak; with the rate rule → 169 MiB; with the startup
    /// window as well → 99–136 MiB; the old 150 ms poll plus SIGTERM grace
    /// peaked at 491 MiB.
    fn sample_interval_for(&self, usage: u64, limit: u64, rate: Option<f64>) -> Duration {
        if limit > 0 && usage.saturating_mul(100) >= limit.saturating_mul(NEAR_LIMIT_PERCENT) {
            return self.near_limit_sample_interval;
        }
        match rate {
            // Nothing is growing: the coarse interval is enough.
            Some(r) if r <= 0.0 || limit <= usage => self.sample_interval,
            Some(r) => {
                let seconds_to_limit = (limit - usage) as f64 / r;
                let predicted = Duration::from_secs_f64(seconds_to_limit) / 4;
                predicted.clamp(self.near_limit_sample_interval, self.sample_interval)
            }
            // No rate yet: probe finely until there is one.
            None => self.near_limit_sample_interval,
        }
    }
}

/// Kill the sandbox tree immediately and report it to the supervisor.
///
/// The group is SIGKILLed *before* the monitor is asked to escalate: a
/// process that breached a hard limit must not get a SIGTERM grace period to
/// keep allocating (that grace was up to 500 ms of extra overshoot). The
/// monitor still runs its own escalation for bookkeeping — it finds the
/// group already gone and returns at once — and the recorded evidence is
/// what turns `Terminated(External)` into `MemoryLimitExceeded` /
/// `ProcessLimitExceeded` (§7.4).
fn trip(process: &crate::process::SupervisedProcess, pid: u32, counter: &AtomicU64, what: &str) {
    counter.fetch_add(1, Ordering::SeqCst);
    kill_group_now(pid);
    process.terminate(TerminateKind::External);
    debug!(pid, limit = what, "watchdog: killed the sandbox tree");
}

/// Enforce the process-count limit for `count` observed members.
///
/// Returns `true` when the sandbox was killed. Called both on kernel events
/// (the tight path: a fork is decided within microseconds) and after a
/// reconcile (a scan can discover members no event reported).
fn enforce_process_limit(
    pid: u32,
    count: u64,
    limits: &WatchdogLimits,
    process: &crate::process::SupervisedProcess,
    evidence: &WatchdogEvidence,
) -> bool {
    evidence.peak_processes.fetch_max(count, Ordering::SeqCst);
    let Some(max) = limits.max_processes else {
        return false;
    };
    if count <= u64::from(max) {
        return false;
    }
    info!(
        pid,
        count, max, "watchdog: process limit exceeded; killing sandbox"
    );
    trip(process, pid, &evidence.process_kills, "processes");
    true
}

/// Spawn the watchdog for a running sandbox.
///
/// Runs on a dedicated OS thread (kqueue waits block) and exits when the
/// sandbox leader exits, when the supervisor has finished the run, when the
/// member set drains, when the lifetime cap is reached, or right after it
/// killed the tree. `None` = not armed, or the thread could not start.
pub fn spawn_watchdog(
    pid: u32,
    process: crate::process::SupervisedProcess,
    limits: WatchdogLimits,
    evidence: Arc<WatchdogEvidence>,
    config: WatchdogConfig,
) -> Option<JoinHandle<()>> {
    if !limits.is_armed() {
        return None;
    }
    let spawned = std::thread::Builder::new()
        .name(format!("nsk-watchdog-{pid}"))
        .spawn(move || {
            if !config.prefer_polling {
                // Start with the fine interval: the first sample has no
                // growth rate to reason about, and a fast allocator can cross
                // the limit inside one coarse interval.
                match events::TreeEvents::new(pid, config.near_limit_sample_interval) {
                    Some(watcher) => {
                        debug!(pid, "watchdog: event-driven enforcement armed");
                        run_event_driven(pid, &process, &limits, &evidence, &config, watcher);
                        return;
                    }
                    None => warn!(
                        pid,
                        "watchdog: kqueue process events unavailable; using the polling fallback"
                    ),
                }
            }
            debug!(pid, interval = ?config.interval, "watchdog: polling enforcement armed");
            run_polling(pid, &process, &limits, &evidence, &config);
        });
    match spawned {
        Ok(handle) => Some(handle),
        Err(e) => {
            error!(pid, error = %e, "watchdog: cannot start the enforcement thread");
            None
        }
    }
}

/// Event-driven loop: membership from kernel events, memory on an adaptive
/// timer, immediate kill on exceedance.
fn run_event_driven(
    pid: u32,
    process: &crate::process::SupervisedProcess,
    limits: &WatchdogLimits,
    evidence: &WatchdogEvidence,
    config: &WatchdogConfig,
    mut watcher: events::TreeEvents,
) {
    let started = Instant::now();
    let mut next_reconcile = Instant::now() + config.reconcile_interval;
    // Previous memory sample: (when, bytes) — used for the growth rate.
    let mut last_sample: Option<(Instant, u64)> = None;

    // Without a memory limit the timer only drives liveness checks, so it
    // stays coarse; with one it starts fine (no rate to reason about yet) and
    // is adapted by `sample_interval_for` afterwards.
    if limits.memory_bytes.is_none() {
        watcher.set_timer(config.sample_interval);
    }

    loop {
        let Some(mut delta) = watcher.wait() else {
            // The event source broke mid-run. Degrade rather than stop
            // enforcing: the polling loop keeps the old guarantee.
            return run_polling(pid, process, limits, evidence, config);
        };

        // Process count first: a fork event is the most time-critical signal
        // and must be decided before anything else in this wake-up.
        if enforce_process_limit(pid, watcher.len() as u64, limits, process, evidence) {
            return;
        }

        if delta.leader_exited || watcher.len() == 0 || process.is_finished() {
            debug!(
                pid,
                members = watcher.len(),
                "watchdog: sandbox finished; exiting"
            );
            return;
        }

        // Reconcile on schedule, or immediately when the kernel reported a
        // tracking gap (a missed registration would otherwise under-count).
        if delta.gap || Instant::now() >= next_reconcile {
            if let Some(scanned) = group_members(pid) {
                watcher.sync(&scanned, &mut delta);
            }
            next_reconcile = Instant::now() + config.reconcile_interval;
            if watcher.len() == 0 {
                debug!(pid, "watchdog: group empty after reconcile; exiting");
                return;
            }
            // A scan can surface members that no event reported; decide the
            // limit on the reconciled set instead of waiting for the timer.
            if enforce_process_limit(pid, watcher.len() as u64, limits, process, evidence) {
                return;
            }
        }

        if !delta.timer {
            continue;
        }

        if started.elapsed() > config.max_lifetime {
            warn!(pid, "watchdog: exceeded lifetime cap; exiting");
            return;
        }

        // Memory has no kqueue filter: sample on the timer and adapt the
        // interval to the remaining headroom and the observed growth rate.
        if let Some(limit) = limits.memory_bytes {
            let pids: Vec<u32> = watcher.members().collect();
            let bytes = aggregate_footprint(&pids);
            let now = Instant::now();
            evidence.peak_memory.fetch_max(bytes, Ordering::SeqCst);
            if bytes > limit {
                info!(
                    pid,
                    bytes,
                    limit,
                    members = pids.len(),
                    "watchdog: memory limit exceeded; killing sandbox"
                );
                trip(process, pid, &evidence.memory_kills, "memory");
                return;
            }
            let rate = last_sample.and_then(|(at, then)| {
                (now > at).then(|| {
                    if bytes > then {
                        (bytes - then) as f64 / (now - at).as_secs_f64()
                    } else {
                        0.0
                    }
                })
            });
            last_sample = Some((now, bytes));
            let next = if started.elapsed() < config.startup_window {
                config.near_limit_sample_interval
            } else {
                config.sample_interval_for(bytes, limit, rate)
            };
            watcher.set_timer(next);
        }
    }
}

/// Fallback loop for hosts where kqueue process events are unavailable.
///
/// Same guarantees as before (scan + kill), with the two improvements that
/// do not depend on the event source: adaptive memory sampling and the
/// grace-free kill.
fn run_polling(
    pid: u32,
    process: &crate::process::SupervisedProcess,
    limits: &WatchdogLimits,
    evidence: &WatchdogEvidence,
    config: &WatchdogConfig,
) {
    let started = Instant::now();
    loop {
        if process.is_finished() {
            debug!(pid, "watchdog: sandbox finished; exiting");
            return;
        }
        if started.elapsed() > config.max_lifetime {
            warn!(pid, "watchdog: exceeded lifetime cap; exiting");
            return;
        }
        std::thread::sleep(config.interval);

        // One group enumeration serves both watchdogs (cgroup-style
        // tree-wide accounting: sum over members).
        let members = match group_members(pid) {
            Some(m) if !m.is_empty() => m,
            Some(_) => {
                // Group leader gone and no members: nothing to enforce.
                debug!(pid, "watchdog: group empty; exiting");
                return;
            }
            None => {
                debug!(pid, "watchdog: group enumeration failed; exiting");
                return;
            }
        };
        evidence
            .peak_processes
            .fetch_max(members.len() as u64, Ordering::SeqCst);

        if let Some(limit) = limits.memory_bytes {
            let bytes = aggregate_footprint(&members);
            evidence.peak_memory.fetch_max(bytes, Ordering::SeqCst);
            if bytes > limit {
                info!(
                    pid,
                    bytes,
                    limit,
                    members = members.len(),
                    "watchdog: memory limit exceeded; killing sandbox"
                );
                trip(process, pid, &evidence.memory_kills, "memory");
                return;
            }
        }

        if enforce_process_limit(pid, members.len() as u64, limits, process, evidence) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn footprint_of_self_is_positive() {
        let bytes = resident_footprint(std::process::id());
        assert!(bytes.is_some(), "proc_pid_rusage must observe self");
        assert!(bytes.unwrap() > 0);
    }

    #[test]
    fn group_members_of_self_is_at_least_one() {
        // This test process is its own group leader in most environments;
        // its pgid is discoverable either way.
        let pgid = unsafe { libc::getpgid(0) };
        let members = group_members(pgid as u32);
        assert!(members.is_some());
        assert!(!members.unwrap().is_empty());
    }

    #[test]
    fn evidence_snapshot_semantics() {
        let e = WatchdogEvidence::default();
        let (oom, pids, peak) = e.snapshot();
        assert_eq!((oom, pids, peak), (None, None, None));
        assert_eq!(e.peak_processes(), None);
        e.memory_kills.store(1, Ordering::SeqCst);
        e.peak_memory.store(42, Ordering::SeqCst);
        e.peak_processes.store(7, Ordering::SeqCst);
        let (oom, pids, peak) = e.snapshot();
        assert_eq!(oom, Some(1));
        assert_eq!(pids, None);
        assert_eq!(peak, Some(42));
        assert_eq!(e.peak_processes(), Some(7));
    }

    #[test]
    fn sampling_interval_tightens_near_the_limit_and_on_fast_growth() {
        let cfg = WatchdogConfig::default();
        // A measured, zero growth rate far from the limit keeps the coarse
        // interval; an unknown rate probes finely.
        assert_eq!(
            cfg.sample_interval_for(10, 100, Some(0.0)),
            cfg.sample_interval
        );
        assert_eq!(
            cfg.sample_interval_for(10, 100, None),
            cfg.near_limit_sample_interval
        );
        // 75% is the static switch point.
        assert_eq!(
            cfg.sample_interval_for(75, 100, None),
            cfg.near_limit_sample_interval,
            "75% must switch to the fine interval"
        );
        assert_eq!(
            cfg.sample_interval_for(99, 100, Some(1.0)),
            cfg.near_limit_sample_interval
        );
        // Slow growth with plenty of headroom: still coarse.
        assert_eq!(
            cfg.sample_interval_for(10_000, 1_000_000, Some(1_000.0)),
            cfg.sample_interval
        );
        // Fast growth must tighten long before the threshold is sampled. At
        // 2 GB/s with 60 MB of headroom the limit is ~30 ms away, so the
        // interval has to be ~7.5 ms — four samples before the wall.
        assert_eq!(
            cfg.sample_interval_for(40_000_000, 100_000_000, Some(2_000_000_000.0)),
            Duration::from_micros(7_500)
        );
        // The same headroom at 1 GB/s is 60 ms away → 15 ms predicted, capped
        // at the coarse interval.
        assert_eq!(
            cfg.sample_interval_for(40_000_000, 100_000_000, Some(1_000_000_000.0)),
            cfg.sample_interval
        );
        // 10 GB/s: 6 ms away → below the fine floor, so clamp there.
        assert_eq!(
            cfg.sample_interval_for(40_000_000, 100_000_000, Some(10_000_000_000.0)),
            cfg.near_limit_sample_interval
        );
        // A zero limit must not be treated as "near" (defensive).
        assert_eq!(
            cfg.sample_interval_for(0, 0, Some(1.0)),
            cfg.sample_interval
        );
    }

    fn spawn_shell(script: &str) -> crate::process::SupervisedProcess {
        let spec = crate::process::ProcessSpec::new("/bin/sh")
            .arg("-c")
            .arg(script);
        crate::monitor::spawn(spec, crate::monitor::SupervisorConfig::default()).unwrap()
    }

    #[tokio::test]
    async fn watchdog_exits_when_process_already_finished() {
        // A finished supervised process makes the watchdog exit promptly.
        let process = spawn_shell("true");
        let _ = process.wait().await;
        let evidence = Arc::new(WatchdogEvidence::default());
        let Some(handle) = spawn_watchdog(
            process.pid(),
            process,
            WatchdogLimits {
                memory_bytes: Some(1024),
                max_processes: None,
            },
            evidence.clone(),
            WatchdogConfig::default(),
        ) else {
            panic!("watchdog thread must start");
        };
        let (oom, pids, _) = evidence.snapshot();
        assert_eq!((oom, pids), (None, None));
        // The thread must exit on its own — no lingering thread per sandbox.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !handle.is_finished() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(handle.is_finished(), "watchdog thread must not leak");
    }

    /// The event-driven watchdog must stop a fork loop **without** waiting
    /// for a poll interval: the fallback interval is 30 s here, so a kill
    /// inside that window can only come from `NOTE_FORK`.
    #[tokio::test]
    async fn process_limit_is_decided_on_fork_events() {
        let process = spawn_shell("sleep 0.1 & sleep 0.1 & sleep 5");
        let evidence = Arc::new(WatchdogEvidence::default());
        let started = Instant::now();
        let handle = spawn_watchdog(
            process.pid(),
            process.clone(),
            WatchdogLimits {
                memory_bytes: None,
                max_processes: Some(1),
            },
            evidence.clone(),
            WatchdogConfig {
                interval: Duration::from_secs(30),
                ..WatchdogConfig::default()
            },
        )
        .expect("watchdog thread");

        let _ = process.wait().await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "fork-driven enforcement must react immediately, took {elapsed:?}"
        );
        let (_, pids, _) = evidence.snapshot();
        assert_eq!(pids, Some(1), "confirmed process-limit kill");
        // Overshoot bound: the limit is 1 process and detection fires on the
        // first child beyond it, so the peak stays at the limit plus the
        // children created while the events were being processed.
        let peak = evidence.peak_processes().unwrap_or(0);
        assert!(
            peak <= 4,
            "event-driven overshoot must stay tiny, peaked at {peak}"
        );
        let _ = handle.join();
    }

    /// The polling fallback still enforces the same limit (at the old
    /// granularity) on hosts where kqueue events are unavailable.
    #[tokio::test]
    async fn polling_fallback_still_enforces_the_process_limit() {
        let process = spawn_shell("sleep 0.05 & sleep 0.05 & sleep 5");
        let evidence = Arc::new(WatchdogEvidence::default());
        let handle = spawn_watchdog(
            process.pid(),
            process.clone(),
            WatchdogLimits {
                memory_bytes: None,
                max_processes: Some(1),
            },
            evidence.clone(),
            WatchdogConfig {
                prefer_polling: true,
                interval: Duration::from_millis(20),
                ..WatchdogConfig::default()
            },
        )
        .expect("watchdog thread");
        let _ = process.wait().await;
        let (_, pids, _) = evidence.snapshot();
        assert_eq!(pids, Some(1), "the fallback must still enforce");
        let _ = handle.join();
    }

    /// Memory overshoot is bounded by the (adaptive) sampling interval.
    ///
    /// The allocator here is deliberately faster than any sampling interval
    /// (4 MiB chunks in a tight loop, several GB/s): the measured peak is
    /// 99–136 MiB for a 96 MiB limit, i.e. one or two sample intervals of
    /// growth. The old 150 ms poll plus SIGTERM grace peaked at 491 MiB with
    /// the same workload — that is the difference this test guards.
    #[tokio::test]
    async fn memory_overshoot_is_bounded_by_the_sample_interval() {
        if !std::path::Path::new("/usr/bin/python3").is_file() {
            eprintln!("skipping: /usr/bin/python3 not present");
            return;
        }
        let limit = 96u64 * 1024 * 1024;
        let process = spawn_shell(
            "/usr/bin/python3 -c 'import time\n\
             b = []\n\
             for i in range(120):\n\
             \x20   b.append(bytearray(4*1024*1024))\n\
             time.sleep(30)'",
        );
        let evidence = Arc::new(WatchdogEvidence::default());
        let handle = spawn_watchdog(
            process.pid(),
            process.clone(),
            WatchdogLimits {
                memory_bytes: Some(limit),
                max_processes: None,
            },
            evidence.clone(),
            WatchdogConfig::default(),
        )
        .expect("watchdog thread");
        let outcome = process.wait().await;
        assert_ne!(
            outcome.reason,
            crate::monitor::OutcomeReason::Exit,
            "the sandbox must be terminated by the watchdog"
        );
        let (oom, _, peak) = evidence.snapshot();
        assert_eq!(oom, Some(1), "confirmed memory-limit kill");
        let peak = peak.unwrap_or(0);
        assert!(peak > limit, "peak must show the exceedance: {peak}");
        // Measured 99–136 MiB against the 96 MiB limit (one or two sample
        // intervals of growth); the old 150 ms poll + SIGTERM grace peaked at
        // 491 MiB with this workload. The bound is 2× to absorb scheduler
        // jitter when the whole test binary runs in parallel.
        assert!(
            peak < limit * 2,
            "overshoot must stay near one sample interval: peak {peak} vs limit {limit}"
        );
        let _ = handle.join();
    }
}
