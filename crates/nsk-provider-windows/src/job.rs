//! Job Object manager (§11.3) — Windows implementation.
//!
//! One Job Object per sandbox: process-set containment, preventive memory /
//! process-count / CPU-rate limits, and whole-tree termination
//! (`TerminateJobObject`; `KILL_ON_JOB_CLOSE` is the crash backstop).
//!
//! **Deterministic limit verdicts (§7.4).** A limit crossing is not inferred
//! from a non-zero exit code here: the job is associated with an IO
//! completion port (`JOBOBJECT_ASSOCIATE_COMPLETION_PORT`), the job-wide
//! memory limit is registered as a notification threshold
//! (`JobObjectNotificationLimitInformation`), and a monitor thread decodes
//! the messages the kernel posts (`JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT`,
//! `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT`, `JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT`,
//! `JOB_OBJECT_MSG_NOTIFICATION_LIMIT`). The counts are published as
//! `ResourceUsage::oom_events` / `pids_limit_hits`, which the runtime maps to
//! `MemoryLimitExceeded` / `ProcessLimitExceeded` — see
//! [`crate::limit_events`] for the portable classification core.
//!
//! Idempotency contract (§9.2): `terminate` and `close` may be called any
//! number of times in any order; every call after the first is a no-op.
//! The handle is closed exactly once (`Drop`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nsk_core::error::SandboxError;
use nsk_core::result::ResourceUsage;
use tracing::{debug, info, warn};

use crate::limit_events::{self, LimitCounters, LimitEvent};
use crate::limits::JobLimits;

/// Completion key the kernel echoes back for every job message.
const COMPLETION_KEY: usize = 0x4E53_4B4A; // "NSKJ"
/// Completion key of the shutdown packet posted by [`LimitMonitor::close`].
const STOP_KEY: usize = 0x4E53_4B53; // "NSKS"
/// Messages handled per pump before returning to the caller. A busy job posts
/// process bookkeeping messages (new/exit) that are not verdicts; the pump
/// must never spin without bound (§2.7).
const PUMP_BUDGET: usize = 1024;

/// Zero-initialized POD for Win32 info structures.
///
/// SAFETY: only instantiated for `Copy` POD structs without padding
/// sensitivities (Win32 info structs are fully defined by the ABI).
fn zeroed<T>() -> T {
    assert!(std::mem::size_of::<T>() > 0, "zeroed<T>: T must not be ZST");
    // SAFETY: POD Win32 structures; caller reads back what the kernel wrote.
    unsafe { std::mem::zeroed() }
}

/// Managed Job Object for one sandbox.
///
/// The raw handle is stored as `isize` so the type stays `Send`/`Sync`
/// without exposing pointer semantics; every API call casts back to
/// `windows_sys::Win32::Foundation::HANDLE`.
pub struct JobObject {
    handle: isize,
    limits: JobLimits,
    terminated: AtomicBool,
    closed: AtomicBool,
    /// Event-driven limit observation (`None` when the job carries no
    /// observable limit, or on a host without notification support).
    monitor: Option<LimitMonitor>,
}

// SAFETY: Job handles from CreateJobObjectW are usable from any thread.
unsafe impl Send for JobObject {}
unsafe impl Sync for JobObject {}

impl std::fmt::Debug for JobObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobObject")
            .field("handle", &self.handle)
            .field("limits", &self.limits)
            .field("terminated", &self.terminated.load(Ordering::SeqCst))
            .field("closed", &self.closed.load(Ordering::SeqCst))
            .field("limit_monitor", &self.monitor.is_some())
            .finish()
    }
}

impl JobObject {
    /// Create the job object and apply limits (§11.3).
    pub fn create(limits: JobLimits) -> Result<Self, SandboxError> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
            JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_BASIC_LIMIT_INFORMATION,
            JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectCpuRateControlInformation,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        };

        // SAFETY: CreateJobObjectW with default security and no name.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(SandboxError::ResourceLimit(format!(
                "CreateJobObjectW failed: {}",
                crate::token::last_error()
            )));
        }
        let handle = handle as isize;

        // SAFETY: handle is a valid job handle; the info struct matches the
        // documented layout for JobObjectExtendedLimitInformation.
        unsafe {
            let mut basic: JOBOBJECT_BASIC_LIMIT_INFORMATION = zeroed();
            let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(pids) = limits.max_processes {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                basic.ActiveProcessLimit = pids;
            }
            // The memory limits below are only consulted by the kernel when
            // their flag bits are set — without them the commit caps are
            // silently ignored (§11.3).
            if limits.memory_bytes.is_some() {
                flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
            }
            basic.LimitFlags = flags;
            let ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
                BasicLimitInformation: basic,
                IoInfo: zeroed(),
                ProcessMemoryLimit: limits.memory_bytes.unwrap_or(0) as usize,
                JobMemoryLimit: limits.memory_bytes.unwrap_or(0) as usize,
                PeakProcessMemoryUsed: 0,
                PeakJobMemoryUsed: 0,
            };
            let rc = SetInformationJobObject(
                handle as _,
                JobObjectExtendedLimitInformation,
                &ext as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if rc == 0 {
                let err = crate::token::last_error();
                CloseHandle(handle as _);
                return Err(SandboxError::ResourceLimit(format!(
                    "SetInformationJobObject(extended) failed: {err}"
                )));
            }

            if let Some(rate) = limits.cpu_rate {
                let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                    ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                        | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                    Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: rate },
                };
                let rc = SetInformationJobObject(
                    handle as _,
                    JobObjectCpuRateControlInformation,
                    &cpu as *const _ as *const core::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                );
                if rc == 0 {
                    let err = crate::token::last_error();
                    CloseHandle(handle as _);
                    return Err(SandboxError::ResourceLimit(format!(
                        "SetInformationJobObject(cpu-rate) failed: {err}"
                    )));
                }
            }

            if limits.ui_restrictions {
                if let Err(e) = apply_ui_restrictions(handle) {
                    CloseHandle(handle as _);
                    return Err(e);
                }
            }
        }

        // Deterministic verdicts (§7.4): the completion port must be
        // associated *before* any process is assigned, or the first
        // crossings are lost. A job whose limits cannot be watched is not
        // handed out — the provider would otherwise lose the classification
        // it claims.
        let monitor = match LimitMonitor::attach(handle, &limits) {
            Ok(m) => m,
            Err(e) => {
                // SAFETY: handle is still owned here (no other holder yet).
                unsafe { CloseHandle(handle as _) };
                return Err(e);
            }
        };

        debug!(limits = %limits.describe(), "job object created with limits");
        Ok(Self {
            handle,
            limits,
            terminated: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            monitor,
        })
    }

    /// Assign a process to the job.
    ///
    /// # Safety
    /// `process_handle` must be a valid process handle with
    /// `PROCESS_SET_QUOTA | PROCESS_TERMINATE` access.
    pub unsafe fn assign(&self, process_handle: isize) -> Result<(), SandboxError> {
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        // SAFETY: caller guarantees the handle is valid and owned.
        let rc = unsafe { AssignProcessToJobObject(self.handle as _, process_handle as _) };
        if rc == 0 {
            return Err(SandboxError::ResourceLimit(format!(
                "AssignProcessToJobObject failed: {}",
                crate::token::last_error()
            )));
        }
        Ok(())
    }

    /// Terminate every process in the job (§11.3 whole-tree kill). Must be
    /// idempotent. An empty job may fail harmlessly (treated as success).
    pub fn terminate(&self) -> Result<(), SandboxError> {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        if self.terminated.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        // SAFETY: handle is a valid job handle.
        let rc = unsafe { TerminateJobObject(self.handle as _, 1) };
        if rc == 0 {
            self.terminated.store(false, Ordering::SeqCst);
            return Err(SandboxError::ResourceLimit(format!(
                "TerminateJobObject failed: {}",
                crate::token::last_error()
            )));
        }
        info!("job object terminated (whole tree)");
        Ok(())
    }

    /// Close the job handle (exactly once). With `KILL_ON_JOB_CLOSE` this
    /// is also the crash-safe cleanup backstop.
    pub fn close(&self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // The monitor waits in `GetQueuedCompletionStatus`: stop it before
        // the handles go away, so `close` never leaves a thread behind.
        if let Some(monitor) = &self.monitor {
            monitor.close();
        }
        // SAFETY: single close guarded by the `closed` flag.
        unsafe { CloseHandle(self.handle as _) };
        debug!("job object handle closed");
    }

    /// Current usage from the job accounting structures (§7.2), including
    /// the kernel-reported limit crossings (§7.4).
    pub fn observe_usage(&self) -> Result<ResourceUsage, SandboxError> {
        use windows_sys::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION,
            JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAndIoAccountingInformation, JobObjectBasicProcessIdList,
            JobObjectExtendedLimitInformation, QueryInformationJobObject,
        };

        let mut usage = ResourceUsage::default();

        // SAFETY: valid handle; struct layouts match the queried classes.
        unsafe {
            let mut io: JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION = zeroed();
            let rc = QueryInformationJobObject(
                self.handle as _,
                JobObjectBasicAndIoAccountingInformation,
                &mut io as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            );
            if rc != 0 {
                let JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION { BasicInfo, IoInfo } = io;
                let JOBOBJECT_BASIC_ACCOUNTING_INFORMATION {
                    TotalUserTime,
                    TotalKernelTime,
                    ..
                } = BasicInfo;
                usage.cpu_time = Some(std::time::Duration::from_nanos(
                    (TotalUserTime as u64).saturating_add(TotalKernelTime as u64) * 100,
                ));
                usage.disk_usage_bytes = Some(IoInfo.ReadTransferCount + IoInfo.WriteTransferCount);
            }

            let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            let rc = QueryInformationJobObject(
                self.handle as _,
                JobObjectExtendedLimitInformation,
                &mut ext as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                std::ptr::null_mut(),
            );
            if rc != 0 && ext.PeakJobMemoryUsed > 0 {
                usage.memory_peak_bytes = Some(ext.PeakJobMemoryUsed as u64);
            }

            // Process count: query with a small list first; grow once when
            // truncated. Never unbounded (§2.7 least privilege / safety).
            let mut n = 16usize;
            for _ in 0..4 {
                let mut buf = vec![
                    0u8;
                    std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()
                        + n * std::mem::size_of::<usize>()
                ];
                let list = buf.as_mut_ptr() as *mut JOBOBJECT_BASIC_PROCESS_ID_LIST;
                let rc = QueryInformationJobObject(
                    self.handle as _,
                    JobObjectBasicProcessIdList,
                    list as *mut core::ffi::c_void,
                    buf.len() as u32,
                    std::ptr::null_mut(),
                );
                if rc == 0 {
                    break;
                }
                let assigned = (*list).NumberOfAssignedProcesses as usize;
                if (*list).NumberOfProcessIdsInList as usize >= assigned {
                    usage.process_count = Some(assigned as u32);
                    break;
                }
                n = assigned + 16;
            }
        }

        // §7.4: publish the kernel-reported crossings. `None` means "this
        // job has no observable limit" (absence is information, never a
        // false zero) — a zero here is a real "watched and nothing crossed".
        if let Some(monitor) = &self.monitor {
            let (memory_events, process_events) = monitor.drain_and_snapshot();
            usage.oom_events = Some(memory_events);
            usage.pids_limit_hits = Some(process_events);
        }

        Ok(usage)
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        self.close();
    }
}

/// Event-driven limit observer for one job (§11.3, §7.4).
///
/// Owns the job's IO completion port and the thread that decodes what the
/// kernel posts to it. The thread only *counts*: enforcement stays where it
/// belongs — preventive for commit limits, `TerminateJobObject` for explicit
/// kills — so a violation report never races the sandbox's own cleanup.
struct LimitMonitor {
    job: isize,
    port: isize,
    counters: Arc<LimitCounters>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// Result of pumping the completion port.
enum Pumped {
    /// At least one message was handled (the queue may hold more).
    Handled,
    /// Nothing was queued within the wait.
    Empty,
    /// Shutdown packet seen, or the port is gone: stop watching.
    Stop,
}

impl LimitMonitor {
    /// Associate a completion port with `job` and start the monitor thread.
    ///
    /// `Ok(None)` when the job carries no observable limit — there is
    /// nothing to watch and no thread is worth starting. Fail-closed
    /// otherwise (§2.4): a job whose limits cannot be watched is refused
    /// rather than silently downgraded to inference from exit codes.
    fn attach(job: isize, limits: &JobLimits) -> Result<Option<Self>, SandboxError> {
        if limits.memory_bytes.is_none() && limits.max_processes.is_none() {
            return Ok(None);
        }

        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::IO::CreateIoCompletionPort;

        // SAFETY: documented completion-port creation — the "file handle"
        // argument is INVALID_HANDLE_VALUE, which creates a port not bound
        // to any file. Two concurrent threads: the monitor thread and the
        // usage collector's non-blocking drain (a limit of one would let the
        // blocked monitor starve the drain at collection time).
        let port =
            unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 2) };
        if port.is_null() || port == INVALID_HANDLE_VALUE {
            return Err(SandboxError::ResourceLimit(format!(
                "CreateIoCompletionPort failed: {}",
                crate::token::last_error()
            )));
        }
        let port = port as isize;

        // SAFETY: `job` and `port` are valid handles owned by this function.
        if let Err(e) = unsafe { associate_and_register(job, port, limits) } {
            // SAFETY: the port was never handed to another thread.
            unsafe { CloseHandle(port as _) };
            return Err(e);
        }

        let counters = Arc::new(LimitCounters::default());
        let thread_counters = Arc::clone(&counters);
        let thread = std::thread::Builder::new()
            .name("nsk-job-limits".into())
            .spawn(move || monitor_loop(job, port, &thread_counters))
            .map_err(|e| {
                // SAFETY: as above — the port is still exclusively ours.
                unsafe { CloseHandle(port as _) };
                SandboxError::ResourceLimit(format!(
                    "cannot start the job limit monitor thread: {e}"
                ))
            })?;

        Ok(Some(Self {
            job,
            port,
            counters,
            thread: Mutex::new(Some(thread)),
        }))
    }

    /// Non-blocking drain, then the current counts.
    ///
    /// The monitor thread competes for the same packets, so a packet queued
    /// right before the child exited may still be *in* the queue when usage
    /// is collected. Draining here closes that race: everything the kernel
    /// posted before the drain started is counted in the returned snapshot.
    fn drain_and_snapshot(&self) -> (u64, u64) {
        while let Pumped::Handled = pump(self.job, self.port, &self.counters, 0) {}
        // The threshold state is persistent, so a crossing is still reported
        // when its message was never dequeued (the kernel suppresses
        // notifications for a process that has not reported its id yet).
        if let Some(flags) = violation_flags(self.job) {
            self.counters.observe_violation(flags);
        }
        self.counters.snapshot()
    }

    /// Wake and join the monitor thread, then release the port.
    fn close(&self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::IO::PostQueuedCompletionStatus;

        // A thread blocked in `GetQueuedCompletionStatus` is only woken by a
        // packet (closing the port under it is not a documented wake-up), so
        // post a shutdown packet and join.
        // SAFETY: the port is valid until the close below.
        unsafe {
            PostQueuedCompletionStatus(self.port as _, 0, STOP_KEY, std::ptr::null());
        }
        let thread = self.thread.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(thread) = thread {
            if thread.join().is_err() {
                warn!("job limit monitor thread panicked");
            }
        }
        // SAFETY: no thread waits on the port any more; single close per
        // monitor (`close` is called once, from `JobObject::close`).
        unsafe { CloseHandle(self.port as _) };
    }
}

/// Associate `port` with `job` and register the notification threshold.
///
/// # Safety
/// `job` must be a valid Job Object handle and `port` a valid completion
/// port; both stay owned by the caller.
unsafe fn associate_and_register(
    job: isize,
    port: isize,
    limits: &JobLimits,
) -> Result<(), SandboxError> {
    use windows_sys::Win32::System::JobObjects::{
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION,
        JobObjectAssociateCompletionPortInformation, JobObjectNotificationLimitInformation,
        SetInformationJobObject, ToleranceIntervalShort, ToleranceLow,
    };

    // SAFETY: documented calls on handles the caller owns; both structs
    // match their information classes.
    unsafe {
        let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: COMPLETION_KEY as *mut core::ffi::c_void,
            CompletionPort: port as _,
        };
        let rc = SetInformationJobObject(
            job as _,
            JobObjectAssociateCompletionPortInformation,
            &association as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
        );
        if rc == 0 {
            return Err(SandboxError::ResourceLimit(format!(
                "SetInformationJobObject(associate completion port) failed: {}",
                crate::token::last_error()
            )));
        }

        // A threshold makes the kernel post JOB_OBJECT_MSG_NOTIFICATION_LIMIT
        // and keep the violated domain in JobObjectLimitViolationInformation
        // (readable as state, so the verdict never depends on catching the
        // message). The job memory limit is the domain this API supports;
        // per-process memory and the active-process limit are covered by the
        // message path (`JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT`,
        // `JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT`).
        if let Some(bytes) = limits.memory_bytes {
            let notification = JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION {
                IoReadBytesLimit: 0,
                IoWriteBytesLimit: 0,
                PerJobUserTimeLimit: 0,
                JobMemoryLimit: bytes,
                // Only consulted for rate-control limits, which are not
                // registered here; kept valid rather than zero.
                RateControlTolerance: ToleranceLow,
                RateControlToleranceInterval: ToleranceIntervalShort,
                LimitFlags: limit_events::LIMIT_JOB_MEMORY,
            };
            let rc = SetInformationJobObject(
                job as _,
                JobObjectNotificationLimitInformation,
                &notification as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION>() as u32,
            );
            if rc == 0 {
                return Err(SandboxError::ResourceLimit(format!(
                    "SetInformationJobObject(notification limit) failed: {} — this host cannot \
                     report job memory crossings, so a limit hit would be indistinguishable \
                     from a program failure (refusing the sandbox)",
                    crate::token::last_error()
                )));
            }
        }
    }
    Ok(())
}

/// Monitor thread body: block on the port, decode, repeat.
fn monitor_loop(job: isize, port: isize, counters: &LimitCounters) {
    use windows_sys::Win32::System::Threading::INFINITE;
    loop {
        match pump(job, port, counters, INFINITE) {
            Pumped::Stop => break,
            // `Empty` is unreachable with INFINITE, but treat it as a stop
            // rather than spinning on a broken port.
            Pumped::Empty => break,
            Pumped::Handled => continue,
        }
    }
    debug!("job limit monitor stopped");
}

/// Drain up to [`PUMP_BUDGET`] messages, waiting up to `wait_ms` for the
/// first one. Never blocks longer than that, never spins (§2.7).
fn pump(job: isize, port: isize, counters: &LimitCounters, wait_ms: u32) -> Pumped {
    use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
    use windows_sys::Win32::System::IO::{GetQueuedCompletionStatus, OVERLAPPED};

    for _ in 0..PUMP_BUDGET {
        let mut message = 0u32;
        let mut key: usize = 0;
        let mut overlapped: *mut OVERLAPPED = std::ptr::null_mut();
        // SAFETY: valid port handle; the out-parameters are stack locals and
        // the overlapped pointer is only written by the API.
        let ok = unsafe {
            GetQueuedCompletionStatus(port as _, &mut message, &mut key, &mut overlapped, wait_ms)
        };
        if ok == 0 {
            // WAIT_TIMEOUT = queue drained. Anything else (e.g.
            // ERROR_ABANDONED_WAIT_0) = the port is gone: stop watching.
            return match crate::token::last_error() {
                WAIT_TIMEOUT => Pumped::Empty,
                _ => Pumped::Stop,
            };
        }
        if key == STOP_KEY {
            return Pumped::Stop;
        }
        if key == COMPLETION_KEY {
            handle_message(job, message, counters);
        }
    }
    Pumped::Handled
}

/// Decode one completion-port message into the counters.
fn handle_message(job: isize, message: u32, counters: &LimitCounters) {
    match limit_events::classify(message) {
        Some(LimitEvent::Notification) => {
            // The message names no domain: the job's violation state does.
            // If the state cannot be read the threshold we registered was
            // the job memory limit, which is what an unreadable violation
            // therefore reports.
            match violation_flags(job) {
                Some(flags) => {
                    if limit_events::violation_is_memory(flags) {
                        info!("job memory limit crossing reported by the kernel");
                    }
                    counters.observe_violation(flags)
                }
                None => counters.record(LimitEvent::Memory),
            }
        }
        Some(event) => {
            info!(event = ?event, "job limit crossing reported by the kernel");
            counters.record(event)
        }
        None => {}
    }
}

/// `ViolationLimitFlags` of the job, or `None` when the query fails.
fn violation_flags(job: isize) -> Option<u32> {
    use windows_sys::Win32::System::JobObjects::{
        JOBOBJECT_LIMIT_VIOLATION_INFORMATION, JobObjectLimitViolationInformation,
        QueryInformationJobObject,
    };

    // SAFETY: valid job handle; the struct matches the queried class.
    unsafe {
        let mut info: JOBOBJECT_LIMIT_VIOLATION_INFORMATION = zeroed();
        let rc = QueryInformationJobObject(
            job as _,
            JobObjectLimitViolationInformation,
            &mut info as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_LIMIT_VIOLATION_INFORMATION>() as u32,
            std::ptr::null_mut(),
        );
        if rc == 0 {
            return None;
        }
        Some(info.ViolationLimitFlags)
    }
}

/// UI restrictions (§11.5-adjacent hardening): deny clipboard access,
/// system-parameter changes, exiting/shutting down the system, global atom
/// access and handle access outside the job.
fn apply_ui_restrictions(handle: isize) -> Result<(), SandboxError> {
    use windows_sys::Win32::System::JobObjects::{
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JobObjectBasicUIRestrictions, SetInformationJobObject,
    };
    // SAFETY: valid handle; layout matches the UI-restrictions class.
    unsafe {
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS,
        };
        let rc = SetInformationJobObject(
            handle as _,
            JobObjectBasicUIRestrictions,
            &ui as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        );
        if rc == 0 {
            return Err(SandboxError::ResourceLimit(format!(
                "SetInformationJobObject(ui) failed: {}",
                crate::token::last_error()
            )));
        }
    }
    Ok(())
}

/// Open a process by pid with job-assignment rights.
///
/// # Safety
/// The returned handle must be closed by the caller
/// ([`close_process_handle`]).
pub unsafe fn open_process_for_job(pid: u32) -> Result<isize, SandboxError> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };
    // SAFETY: documented OpenProcess call; the caller owns the handle.
    let handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return Err(SandboxError::ResourceLimit(format!(
            "OpenProcess({pid}) failed: {}",
            crate::token::last_error()
        )));
    }
    Ok(handle as isize)
}

/// Close a process handle opened by [`open_process_for_job`].
///
/// # Safety
/// The handle must have been returned by [`open_process_for_job`] and not
/// closed before.
pub unsafe fn close_process_handle(handle: isize) {
    use windows_sys::Win32::Foundation::CloseHandle;
    // SAFETY: caller guarantees single ownership per the contract.
    unsafe { CloseHandle(handle as _) };
}

/// Resume every thread of a suspended process (after job assignment).
///
/// The supervisor spawns the child with `CREATE_SUSPENDED` so the process
/// can be placed under the Job Object **before** its first instruction runs
/// (no escape window for grandchildren). Resumption walks the toolhelp
/// thread snapshot.
pub fn resume_process_threads(pid: u32) -> Result<usize, SandboxError> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    // SAFETY: snapshot + iteration per the documented toolhelp protocol;
    // every opened thread handle is closed on all paths.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
            return Err(SandboxError::ResourceLimit(format!(
                "CreateToolhelp32Snapshot failed: {}",
                crate::token::last_error()
            )));
        }

        let mut resumed = 0usize;
        let mut entry: THREADENTRY32 = zeroed();
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut iter_rc = Thread32First(snapshot, &mut entry);
        while iter_rc != 0 {
            if entry.th32OwnerProcessID == pid {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                if !thread.is_null() {
                    ResumeThread(thread);
                    CloseHandle(thread);
                    resumed += 1;
                }
            }
            iter_rc = Thread32Next(snapshot, &mut entry);
        }
        CloseHandle(snapshot);

        if resumed == 0 {
            return Err(SandboxError::ResourceLimit(format!(
                "no threads resumed for pid {pid}"
            )));
        }
        Ok(resumed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn job_object_lifecycle() {
        if !cfg!(windows) {
            return;
        }
        let job = JobObject::create(JobLimits::from_policy(64 * 1024 * 1024, 4, Some(0.5), true))
            .expect("job creation");
        let usage = job.observe_usage().expect("usage query");
        assert_eq!(usage.process_count, Some(0));
        job.terminate()
            .expect("terminate (empty job is ok or harmless)");
        job.terminate().expect("idempotent terminate");
        job.close();
        job.close();
        drop(job);
    }

    /// A job with limits is wired to the completion port, so "nothing
    /// crossed" is a real observed zero — the runtime only classifies a
    /// limit from a non-zero count (§7.4).
    #[test]
    fn observable_limits_report_a_real_zero() {
        if !cfg!(windows) {
            return;
        }
        let job = JobObject::create(JobLimits::from_policy(64 * 1024 * 1024, 4, None, true))
            .expect("job creation");
        let usage = job.observe_usage().expect("usage query");
        assert_eq!(
            usage.oom_events,
            Some(0),
            "memory crossings must be observable (completion port + notification limit)"
        );
        assert_eq!(
            usage.pids_limit_hits,
            Some(0),
            "process-limit crossings must be observable (completion port)"
        );
        job.close();
    }

    /// Without a limit there is no mechanism to watch: absent, not zero —
    /// absence is information (`ResourceUsage` contract).
    #[test]
    fn unlimited_job_reports_absence() {
        if !cfg!(windows) {
            return;
        }
        let job = JobObject::create(JobLimits {
            memory_bytes: None,
            max_processes: None,
            cpu_rate: None,
            ui_restrictions: false,
        })
        .expect("job creation");
        let usage = job.observe_usage().expect("usage query");
        assert_eq!(usage.oom_events, None);
        assert_eq!(usage.pids_limit_hits, None);
        job.close();
    }
}
