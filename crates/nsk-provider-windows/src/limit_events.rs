//! Event-driven limit classification (§11.3) — portable core.
//!
//! Windows reports a Job Object limit crossing in two shapes, and both are
//! needed for a *deterministic* verdict (§7.4, no "non-zero exit therefore
//! OOM" inference):
//!
//! * **events** — messages on the job's IO completion port
//!   (`JOBOBJECT_ASSOCIATE_COMPLETION_PORT`): every message id we consume
//!   names the domain directly (`JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT`,
//!   `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT`, `JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT`,
//!   `JOB_OBJECT_MSG_NOTIFICATION_LIMIT`);
//! * **state** — `JOBOBJECT_LIMIT_VIOLATION_INFORMATION` (queried with
//!   `JobObjectLimitViolationInformation`), which persists after a
//!   `JobObjectNotificationLimitInformation` threshold was crossed and
//!   reports the domain in `ViolationLimitFlags`.
//!
//! This module holds the part that is neither Win32 call nor thread: the
//! message → domain mapping and the counters the usage reporter reads. It
//! compiles and is unit-tested on every platform; [`crate::job`] only does
//! the OS calls. The mirrored Win32 constants are asserted equal to the
//! real ones on Windows hosts (see `mirrors_win32_values`).

use std::sync::atomic::{AtomicU64, Ordering};

/// `JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT`: a process creation was refused
/// because the job's active-process limit was reached.
pub const MSG_ACTIVE_PROCESS_LIMIT: u32 = 3;
/// `JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT`: a process hit the per-process
/// commit limit.
pub const MSG_PROCESS_MEMORY_LIMIT: u32 = 9;
/// `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT`: the job hit its job-wide commit limit.
pub const MSG_JOB_MEMORY_LIMIT: u32 = 10;
/// `JOB_OBJECT_MSG_NOTIFICATION_LIMIT`: a limit registered through
/// `JobObjectNotificationLimitInformation` was crossed.
pub const MSG_NOTIFICATION_LIMIT: u32 = 11;

/// `JOB_OBJECT_LIMIT_PROCESS_MEMORY` (`LimitFlags` bit).
pub const LIMIT_PROCESS_MEMORY: u32 = 0x100;
/// `JOB_OBJECT_LIMIT_JOB_MEMORY` (`LimitFlags` bit; also the bit registered
/// through `JobObjectNotificationLimitInformation`).
pub const LIMIT_JOB_MEMORY: u32 = 0x200;

/// A limit crossing the kernel reported for the sandbox's job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitEvent {
    /// The memory domain was crossed (job-wide or per-process commit).
    Memory,
    /// A process creation was refused by the active-process limit.
    ProcessCount,
    /// A notification threshold was crossed; the domain must be read from
    /// the job's violation state, not from the message.
    Notification,
}

/// Map a completion-port message id to the domain it proves.
///
/// Everything else (process added/exited, end-of-job-time, silo events) is
/// bookkeeping noise for this provider and maps to `None` — an unrecogized
/// message is never guessed into a limit verdict (§7.4).
pub fn classify(message: u32) -> Option<LimitEvent> {
    match message {
        MSG_PROCESS_MEMORY_LIMIT | MSG_JOB_MEMORY_LIMIT => Some(LimitEvent::Memory),
        MSG_ACTIVE_PROCESS_LIMIT => Some(LimitEvent::ProcessCount),
        MSG_NOTIFICATION_LIMIT => Some(LimitEvent::Notification),
        _ => None,
    }
}

/// Did a `ViolationLimitFlags` word report a memory-domain violation?
pub fn violation_is_memory(violation_flags: u32) -> bool {
    violation_flags & (LIMIT_PROCESS_MEMORY | LIMIT_JOB_MEMORY) != 0
}

/// Kernel-reported limit crossings for one job.
///
/// Both counters start at zero and only ever move by kernel report: the
/// usage reporter publishes them as `ResourceUsage::oom_events` /
/// `pids_limit_hits`, which the runtime turns into `MemoryLimitExceeded` /
/// `ProcessLimitExceeded` **only** when they are non-zero (§7.4).
#[derive(Debug, Default)]
pub struct LimitCounters {
    memory: AtomicU64,
    process: AtomicU64,
}

impl LimitCounters {
    /// Record one decoded event. `Notification` carries no domain — the
    /// caller resolves it through [`Self::observe_violation`].
    pub fn record(&self, event: LimitEvent) {
        match event {
            LimitEvent::Memory => {
                self.memory.fetch_add(1, Ordering::SeqCst);
            }
            LimitEvent::ProcessCount => {
                self.process.fetch_add(1, Ordering::SeqCst);
            }
            LimitEvent::Notification => {}
        }
    }

    /// Record a crossed threshold from `ViolationLimitFlags`.
    ///
    /// The violation state is sticky — it stays set for the life of the job
    /// and is read once per usage observation — so this saturates at one
    /// instead of accumulating. A real event count from
    /// [`Self::record`] is never lowered.
    pub fn observe_violation(&self, violation_flags: u32) {
        if violation_is_memory(violation_flags) {
            self.memory.fetch_max(1, Ordering::SeqCst);
        }
    }

    /// `(memory_events, process_events)`.
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.memory.load(Ordering::SeqCst),
            self.process.load(Ordering::SeqCst),
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn messages_map_to_domains() {
        assert_eq!(classify(MSG_JOB_MEMORY_LIMIT), Some(LimitEvent::Memory));
        assert_eq!(classify(MSG_PROCESS_MEMORY_LIMIT), Some(LimitEvent::Memory));
        assert_eq!(
            classify(MSG_ACTIVE_PROCESS_LIMIT),
            Some(LimitEvent::ProcessCount)
        );
        assert_eq!(
            classify(MSG_NOTIFICATION_LIMIT),
            Some(LimitEvent::Notification)
        );
    }

    #[test]
    fn bookkeeping_messages_are_not_verdicts() {
        // NEW_PROCESS(6), EXIT_PROCESS(7), ABNORMAL_EXIT_PROCESS(8),
        // END_OF_JOB_TIME(1), END_OF_PROCESS_TIME(2), ACTIVE_PROCESS_ZERO(4),
        // JOB_CYCLE_TIME_LIMIT(12), SILO_TERMINATED(13) and unknown ids.
        for message in [0u32, 1, 2, 4, 5, 6, 7, 8, 12, 13, 99] {
            assert_eq!(classify(message), None, "message {message} must not map");
        }
    }

    #[test]
    fn counters_accumulate_per_domain() {
        let c = LimitCounters::default();
        assert_eq!(c.snapshot(), (0, 0));
        c.record(LimitEvent::Memory);
        c.record(LimitEvent::Memory);
        c.record(LimitEvent::ProcessCount);
        assert_eq!(c.snapshot(), (2, 1));
    }

    #[test]
    fn violation_state_saturates_without_hiding_events() {
        let c = LimitCounters::default();
        // Repeated reads of the sticky violation state must not inflate the
        // count (it is read on every usage observation).
        c.observe_violation(LIMIT_JOB_MEMORY);
        c.observe_violation(LIMIT_JOB_MEMORY);
        c.observe_violation(LIMIT_JOB_MEMORY | LIMIT_PROCESS_MEMORY);
        assert_eq!(c.snapshot().0, 1);

        // A real event count is never lowered by a later state read.
        let c = LimitCounters::default();
        c.record(LimitEvent::Memory);
        c.record(LimitEvent::Memory);
        c.observe_violation(LIMIT_JOB_MEMORY);
        assert_eq!(c.snapshot().0, 2);
    }

    #[test]
    fn non_memory_violations_do_not_count() {
        let c = LimitCounters::default();
        // Job time (0x4), read bytes (0x10000), write bytes (0x20000),
        // CPU rate control (0x40000): real limits, not the memory domain.
        for flags in [0u32, 0x4, 0x1_0000, 0x2_0000, 0x4_0000] {
            c.observe_violation(flags);
        }
        assert_eq!(c.snapshot(), (0, 0));
        assert!(!violation_is_memory(0x2_0000));
        assert!(violation_is_memory(LIMIT_PROCESS_MEMORY));
        assert!(violation_is_memory(LIMIT_JOB_MEMORY));
    }

    /// The mirrors above must equal the real Win32 values, or the counters
    /// would silently watch the wrong messages on a Windows host.
    #[cfg(windows)]
    #[test]
    fn mirrors_win32_values() {
        use windows_sys::Win32::System::JobObjects::{
            JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        };
        use windows_sys::Win32::System::SystemServices::{
            JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT, JOB_OBJECT_MSG_JOB_MEMORY_LIMIT,
            JOB_OBJECT_MSG_NOTIFICATION_LIMIT, JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT,
        };
        assert_eq!(
            MSG_ACTIVE_PROCESS_LIMIT,
            JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT
        );
        assert_eq!(
            MSG_PROCESS_MEMORY_LIMIT,
            JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT
        );
        assert_eq!(MSG_JOB_MEMORY_LIMIT, JOB_OBJECT_MSG_JOB_MEMORY_LIMIT);
        assert_eq!(MSG_NOTIFICATION_LIMIT, JOB_OBJECT_MSG_NOTIFICATION_LIMIT);
        assert_eq!(LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_PROCESS_MEMORY);
        assert_eq!(LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_JOB_MEMORY);
    }
}
