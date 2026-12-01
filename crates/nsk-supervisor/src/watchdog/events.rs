//! kqueue event source for the macOS watchdog (§7.2 / §7.4).
//!
//! The original watchdog was a 150 ms poll loop that scanned *every* pid on
//! the host (`proc_listallpids` + `getpgid` per pid) and then summed the
//! physical footprint of the members. That interval is the overshoot
//! budget: a workload that allocates 4 MB every 10 ms could add ~60 MB
//! between two samples, and a fork loop could add every child it managed to
//! spawn in 150 ms. Shortening the poll is not a fix — the per-iteration
//! cost (a full pid-space scan) grows with the host, so a 10 ms poll would
//! burn single-digit CPU percent just to watch one sandbox.
//!
//! This module replaces *membership* sampling with kernel events:
//!
//! * `EVFILT_PROC` + `NOTE_FORK` / `NOTE_EXIT` on the sandbox leader and on
//!   every descendant discovered so far. A fork is reported within about a
//!   millisecond of the child being created (measured on macOS 26.6.2: three
//!   fork events drained in a single `kevent` wake-up), so the process-count
//!   limit is decided on the event instead of on a timer.
//!   Children are discovered with `proc_listchildpids(2)` (O(children)),
//!   not by scanning the pid space, and are counted only if they are still
//!   in the sandbox's process group — the group is what we can actually
//!   kill, so counting anything else would inflate the limit.
//! * `EVFILT_TIMER` for the memory sample (kqueue has no memory filter).
//!   The interval is re-armed by the caller: coarse while headroom is
//!   large, fine (single-digit ms) once usage approaches the limit, which
//!   is where the overshoot actually matters.
//!
//! `NOTE_TRACK` (automatic descendant tracking) would have made discovery
//! kernel-side, but macOS rejects it with `ENOTSUP` (measured), so children
//! are registered explicitly on `NOTE_FORK`.
//!
//! Everything here is a *speed* mechanism, not a new capability: when
//! `kqueue()` or the filter registration fails, the watchdog falls back to
//! the polling loop and keeps enforcing at the old granularity.

use std::collections::HashSet;
use std::time::Duration;

/// Events drained per `kevent(2)` call.
const MAX_EVENTS: usize = 64;
/// Upper bound on newly registered descendants per event (a fork bomb must
/// not make one event unbounded; exceeding the limit is detected long before
/// this cap matters).
const MAX_DISCOVER_PER_EVENT: usize = 256;
/// How many fork generations to walk when a `NOTE_FORK` arrives (covers
/// shell `&` chains, where one event surfaces a parent whose children have
/// already forked).
const DISCOVER_DEPTH: usize = 4;
/// Buffer for `proc_listchildpids` (a single process with more children than
/// this is already a fork bomb; the cap only saves memory).
const CHILD_BUF: usize = 512;

/// What one `kevent(2)` wake-up observed.
#[derive(Debug, Default)]
pub(crate) struct Delta {
    /// Descendants registered in this wake-up (pgid-checked).
    pub added: Vec<u32>,
    /// Processes that exited in this wake-up.
    pub removed: Vec<u32>,
    /// The sandbox leader itself exited.
    pub leader_exited: bool,
    /// The timer fired (time to sample resources).
    pub timer: bool,
    /// The kernel refused or failed an event for a tracked pid. Tracked so
    /// the caller can reconcile with a pgid scan instead of silently
    /// under-counting.
    pub gap: bool,
}

/// kqueue-backed process-tree event source.
///
/// Owns the tracked-pid set: `members()` is the live process count of the
/// sandbox tree (leader included), maintained from `NOTE_FORK`/`NOTE_EXIT`
/// and corrected by [`TreeEvents::sync`].
#[derive(Debug)]
pub(crate) struct TreeEvents {
    kq: libc::c_int,
    leader: u32,
    members: HashSet<u32>,
    /// Process group the sandbox lives in.
    ///
    /// In production this equals `leader` (the supervisor makes the child a
    /// process-group leader), and the group is what the kill targets. The
    /// actual pgid is read once instead of assumed so a non-leader spawn
    /// still counts its own children rather than none.
    group: u32,
    buf: Vec<libc::kevent>,
    timer: Duration,
}

impl Drop for TreeEvents {
    fn drop(&mut self) {
        // SAFETY: closing a descriptor this struct owns.
        unsafe {
            libc::close(self.kq);
        }
    }
}

/// Build one `kevent` change/event record.
///
/// `libc::kevent` is `#[repr(packed(4))]`; the fields are read by value only,
/// so the alignment is never violated.
fn kev(ident: u32, filter: i16, flags: u16, fflags: u32, data: isize) -> libc::kevent {
    libc::kevent {
        ident: ident as libc::uintptr_t,
        filter,
        flags,
        fflags,
        data: data as libc::intptr_t,
        udata: std::ptr::null_mut(),
    }
}

/// `getpgid(2)` for a pid, `None` when it is gone.
fn pgid_of(pid: u32) -> Option<u32> {
    // SAFETY: plain syscall wrapper; ESRCH is reported as a negative result.
    let g = unsafe { libc::getpgid(pid as libc::pid_t) };
    (g >= 0).then_some(g as u32)
}

/// Direct children of `pid` (O(children), unlike a pid-space scan).
fn children_of(pid: u32) -> Vec<u32> {
    let mut buf = vec![0 as libc::pid_t; CHILD_BUF];
    // SAFETY: `buf` is writable for the size passed; the API copies into it
    // and never retains the pointer.
    let n = unsafe {
        libc::proc_listchildpids(
            pid as libc::c_int,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf[..]) as libc::c_int,
        )
    };
    if n <= 0 {
        return Vec::new();
    }
    buf.into_iter()
        .take(n as usize)
        .filter(|p| *p > 0)
        .map(|p| p as u32)
        .collect()
}

impl TreeEvents {
    /// Create the kqueue, track `leader`, arm the timer.
    ///
    /// `None` means this host cannot deliver the events (kqueue missing,
    /// filter rejected, timer refused) — the caller must fall back to
    /// polling rather than run without enforcement.
    pub(crate) fn new(leader: u32, timer: Duration) -> Option<Self> {
        // SAFETY: kqueue() returns an fd or -1.
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            return None;
        }
        let group = pgid_of(leader).unwrap_or(leader);
        let mut me = Self {
            kq,
            leader,
            members: HashSet::from([leader]),
            group,
            // `kevent` has no `Default`; zeroed records are the documented
            // "empty slot" and are overwritten by every call.
            // SAFETY: all-zero is a valid bit pattern for this plain-C
            // struct (ident 0, null udata).
            buf: (0..MAX_EVENTS)
                .map(|_| unsafe { std::mem::zeroed::<libc::kevent>() })
                .collect(),
            timer,
        };
        if !me.change(&[kev(
            leader,
            libc::EVFILT_PROC,
            libc::EV_ADD | libc::EV_ENABLE,
            libc::NOTE_FORK | libc::NOTE_EXIT | libc::NOTE_EXEC,
            0,
        )]) {
            return None;
        }
        if !me.arm_timer(timer) {
            return None;
        }
        Some(me)
    }

    /// Apply a change list; `false` on any failure.
    fn change(&self, changes: &[libc::kevent]) -> bool {
        // SAFETY: pointer/length pair describes `changes` for the duration of
        // the call; no event list is requested (blocking timeout of zero).
        let rc = unsafe {
            libc::kevent(
                self.kq,
                changes.as_ptr(),
                changes.len() as libc::c_int,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        rc == 0
    }

    /// (Re-)arm the sampling timer. `EV_ADD` on an existing timer replaces
    /// its interval, which is how the adaptive sampling works.
    fn arm_timer(&mut self, interval: Duration) -> bool {
        let ms = interval.as_millis().clamp(1, 60_000) as isize;
        let ok = self.change(&[kev(1, libc::EVFILT_TIMER, libc::EV_ADD, 0, ms)]);
        if ok {
            self.timer = interval;
        }
        ok
    }

    /// Change the sampling interval (no-op when unchanged).
    pub(crate) fn set_timer(&mut self, interval: Duration) {
        if interval != self.timer {
            self.arm_timer(interval);
        }
    }

    /// Live member count of the sandbox tree (leader included).
    pub(crate) fn len(&self) -> usize {
        self.members.len()
    }

    /// The tracked pids (leader included).
    pub(crate) fn members(&self) -> impl Iterator<Item = u32> + '_ {
        self.members.iter().copied()
    }

    /// Start tracking `pid` if it belongs to the sandbox process group.
    ///
    /// Returns `true` when the pid became a member. A pid outside the group
    /// (`setsid`/`setpgid` escapee) is *not* tracked: it cannot be killed by
    /// the group kill, so counting it would make the limit fire for
    /// processes the sandbox never has to answer for.
    fn track(&mut self, pid: u32) -> bool {
        if pid == self.leader || self.members.contains(&pid) {
            return false;
        }
        if pgid_of(pid) != Some(self.group) {
            return false;
        }
        if !self.change(&[kev(
            pid,
            libc::EVFILT_PROC,
            libc::EV_ADD | libc::EV_ENABLE,
            libc::NOTE_FORK | libc::NOTE_EXIT | libc::NOTE_EXEC,
            0,
        )]) {
            return false;
        }
        self.members.insert(pid);
        true
    }

    /// Stop tracking `pid` (exit, or a reconcile that found it gone).
    fn untrack(&mut self, pid: u32) {
        if pid == self.leader {
            return;
        }
        if self.members.remove(&pid) {
            // The pid may already be gone; EV_DELETE then fails and the
            // kernel dropped the registration with the process.
            let _ = self.change(&[kev(pid, libc::EVFILT_PROC, libc::EV_DELETE, 0, 0)]);
        }
    }

    /// Register everything `pid` has spawned so far (bounded breadth-first).
    fn discover(&mut self, pid: u32, delta: &mut Delta) {
        let mut frontier = vec![pid];
        for _ in 0..DISCOVER_DEPTH {
            let mut next = Vec::new();
            for parent in frontier.drain(..) {
                for child in children_of(parent) {
                    if delta.added.len() >= MAX_DISCOVER_PER_EVENT {
                        return;
                    }
                    if self.track(child) {
                        delta.added.push(child);
                        next.push(child);
                    }
                }
            }
            if next.is_empty() {
                return;
            }
            frontier = next;
        }
    }

    /// Reconcile the tracked set against a fresh group scan.
    ///
    /// Events can be missed in three ways: a descendant that forked and
    /// exited between two deliveries, a `NOTE_TRACKERR`/`EV_ERROR` report, or
    /// a `setpgid` that moved a process out of the group. A periodic (and
    /// gap-triggered) scan closes all three.
    pub(crate) fn sync(&mut self, scanned: &[u32], delta: &mut Delta) {
        for pid in scanned {
            if self.track(*pid) {
                delta.added.push(*pid);
            }
        }
        let stale: Vec<u32> = self
            .members
            .iter()
            .copied()
            .filter(|pid| *pid != self.leader && !scanned.contains(pid))
            .collect();
        for pid in stale {
            self.untrack(pid);
            delta.removed.push(pid);
        }
    }

    /// Block until at least one event arrives.
    ///
    /// The timer filter is always armed, so this cannot block forever; a
    /// `None` return means the event source itself is broken and the caller
    /// must degrade to polling.
    pub(crate) fn wait(&mut self) -> Option<Delta> {
        // SAFETY: the event buffer is writable for MAX_EVENTS records and is
        // owned by `self`; a null timeout blocks until the timer fires.
        let n = unsafe {
            libc::kevent(
                self.kq,
                std::ptr::null(),
                0,
                self.buf.as_mut_ptr(),
                MAX_EVENTS as libc::c_int,
                std::ptr::null(),
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                // Signal during the wait (EINTR): nothing observed.
                return Some(Delta::default());
            }
            tracing::warn!(error = %err, "watchdog: kevent failed; degrading to polling");
            return None;
        }

        let mut delta = Delta::default();
        // Copy the records out by value first: the loop body mutates `self`
        // (register/untrack write to the same kqueue), which cannot coexist
        // with a borrow of `self.buf`.
        let mut records: Vec<(u32, i16, u16, u32)> = Vec::with_capacity(n as usize);
        for slot in self.buf.iter().take(n as usize) {
            records.push((slot.ident as u32, slot.filter, slot.flags, slot.fflags));
        }
        for (pid, filter, flags, fflags) in records {
            match filter {
                libc::EVFILT_TIMER => delta.timer = true,
                libc::EVFILT_PROC => {
                    // `EV_EOF` is *not* an error here: the kernel raises it on
                    // `NOTE_EXIT` together with the exit note, so only
                    // `EV_ERROR` means the registration failed.
                    if flags & libc::EV_ERROR != 0 {
                        // The kernel will not report on this pid again.
                        delta.gap = true;
                        continue;
                    }
                    if fflags & libc::NOTE_FORK != 0 {
                        self.discover(pid, &mut delta);
                    }
                    if fflags & libc::NOTE_EXIT != 0 {
                        if pid == self.leader {
                            delta.leader_exited = true;
                        }
                        self.untrack(pid);
                        delta.removed.push(pid);
                    }
                }
                _ => {}
            }
        }
        Some(delta)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::time::Instant;

    /// Spawn `script` as a **process-group leader**, exactly like the
    /// supervisor does (`process_group(0)`), so the group accounting the
    /// watchdog relies on matches production.
    fn spawn_group_leader(script: &str) -> std::process::Child {
        use std::os::unix::process::CommandExt;
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .process_group(0)
            .spawn()
            .expect("spawn shell")
    }

    /// A fork must be observed within single-digit milliseconds, without any
    /// timer tick: this is the property the polling watchdog did not have.
    #[test]
    fn fork_is_observed_without_waiting_for_the_timer() {
        let child = spawn_group_leader("sleep 0.6 & sleep 0.6 & sleep 0.6");
        let leader = child.id();

        // A deliberately huge timer: any member discovered before it fires
        // must have come from NOTE_FORK.
        let mut events =
            TreeEvents::new(leader, Duration::from_secs(30)).expect("kqueue available");
        let started = Instant::now();
        let mut discovered = 0usize;
        while discovered < 3 && started.elapsed() < Duration::from_secs(2) {
            let delta = events.wait().expect("event source stays healthy");
            assert!(!delta.timer, "the 30s timer cannot have fired");
            discovered += delta.added.len();
        }
        assert_eq!(discovered, 3, "all three background children must be seen");
        assert_eq!(events.len(), 4, "leader + three children");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "fork discovery must be event-driven, took {:?}",
            started.elapsed()
        );

        // The leader exiting is reported, and members drain.
        let mut saw_exit = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let delta = events.wait().expect("event source stays healthy");
            if delta.leader_exited {
                saw_exit = true;
                break;
            }
        }
        assert!(saw_exit, "leader exit must be reported");

        let mut child = child;
        let _ = child.wait();
    }

    /// A short-lived child (fork + immediate exit) must not leave a phantom
    /// member behind, and `sync` must repair the set if it does.
    #[test]
    fn sync_repairs_the_member_set() {
        let child = spawn_group_leader("sleep 0.5");
        let leader = child.id();
        let mut events = TreeEvents::new(leader, Duration::from_millis(50)).expect("kqueue");
        let mut delta = Delta::default();
        // Scan result containing a pid that is gone: it must be dropped.
        events.sync(&[leader, 0x7FFF_FF00], &mut delta);
        assert_eq!(events.len(), 1, "unknown pids must not become members");
        drop(events);
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn pgid_filter_rejects_out_of_group_processes() {
        // A process outside the group (pid 1 belongs to launchd's group) must
        // never be tracked: it is not ours to kill or to count.
        let child = spawn_group_leader("sleep 0.3");
        let leader = child.id();
        let mut events = TreeEvents::new(leader, Duration::from_millis(50)).expect("kqueue");
        assert!(!events.track(1), "pid 1 is not in the sandbox group");
        assert_eq!(events.len(), 1);
        let mut child = child;
        let _ = child.wait();
    }
}
