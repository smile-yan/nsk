//! Restricted-token / AppContainer process creation (§11.4, §11.5) —
//! `CreateProcessAsUserW` / `CreateProcessW` with self-managed pipes,
//! feeding the supervisor's [`PreSpawnedChild`] path.
//!
//! std/tokio cannot spawn with an alternate token or security capabilities,
//! so the provider builds the spawn itself:
//!
//! * three anonymous pipes (stdin/stdout/stderr); the child ends are
//!   inheritable, the parent ends are stripped of `HANDLE_FLAG_INHERIT`;
//! * `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so the child
//!   inherits **exactly** the three pipe ends — never unrelated inheritable
//!   handles (other sandboxes' pipe ends during concurrent spawns, console
//!   handles, …). `bInheritHandles=TRUE` without an allowlist would leak
//!   every inheritable handle in this process into the sandbox;
//! * §11.4 ([`spawn_with_token`]): the child is created with a restricted
//!   primary token via `CreateProcessAsUserW`;
//! * §11.5 ([`spawn_in_appcontainer`]): the child is created inside an
//!   AppContainer via `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`
//!   carrying the profile SID (no capabilities granted — network and
//!   brokered resources stay denied);
//! * `CREATE_SUSPENDED` (from the caller's `ProcessSpec.creation_flags`) so
//!   the supervisor can place the child under the Job Object before its
//!   first instruction — the same no-escape-window contract as the
//!   std-spawn path (§11.3);
//! * the exit future waits on the process handle on the blocking pool and
//!   reads the exit code via `GetExitCodeProcess`; dropping it terminates
//!   the process (kill-on-drop parity with the tokio path).

use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;

use nsk_core::error::SandboxError;
use nsk_core::result::ExitInfo;
use nsk_supervisor::monitor::{ChildExit, ChildExitFuture, PreSpawnedChild};
use nsk_supervisor::process::ProcessSpec;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD, HANDLE, HANDLE_FLAG_INHERIT,
    SetHandleInformation, WAIT_FAILED,
};
use windows_sys::Win32::Security::{SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW, CreateProcessWithTokenW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LOGON_WITH_PROFILE, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::appcontainer::AppContainerProfile;
use crate::cmdline;
use crate::token::{RestrictedToken, last_error};

/// Owns a handle until [`HandleGuard::disarm`] hands ownership away.
struct HandleGuard(HANDLE);

impl HandleGuard {
    fn disarm(self) -> HANDLE {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        // SAFETY: the guard owns the handle until disarmed.
        unsafe { CloseHandle(self.0) };
    }
}

/// Deletes the proc-thread attribute list on scope exit.
struct AttrListGuard(LPPROC_THREAD_ATTRIBUTE_LIST);

impl Drop for AttrListGuard {
    fn drop(&mut self) {
        // SAFETY: the list was successfully initialized by the creator.
        unsafe { DeleteProcThreadAttributeList(self.0) };
    }
}

/// Owns the child process handle inside the exit future: waits, reads the
/// exit code, and terminates the process when dropped without a completed
/// wait (kill-on-drop parity with the tokio spawn path).
struct ProcessHandleGuard(HANDLE);

impl Drop for ProcessHandleGuard {
    fn drop(&mut self) {
        // SAFETY: the guard owns the handle. Terminating an already-exited
        // process is a harmless error (ERROR_ACCESS_DENIED), so the normal
        // path needs no disarm.
        unsafe {
            let _ = TerminateProcess(self.0, 1);
            CloseHandle(self.0);
        }
    }
}

fn spawn_err(context: &str) -> SandboxError {
    SandboxError::Spawn(format!("{context} failed: {}", last_error()))
}

/// Create one anonymous pipe; returns (read, write). Both ends inheritable
/// (the caller strips inheritance from the parent end).
fn create_pipe(sa: &SECURITY_ATTRIBUTES) -> Result<(HANDLE, HANDLE), SandboxError> {
    let mut read: HANDLE = std::ptr::null_mut();
    let mut write: HANDLE = std::ptr::null_mut();
    // SAFETY: documented CreatePipe protocol; the guard-owning caller closes
    // both ends on every path.
    let rc = unsafe { CreatePipe(&mut read, &mut write, sa, 0) };
    if rc == 0 {
        return Err(spawn_err("CreatePipe"));
    }
    Ok((read, write))
}

/// Encode an OsStr argument as UTF-16 (lossless on Windows).
fn wide_arg(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().collect()
}

/// The identity the child process is created with.
#[derive(Clone, Copy)]
enum SpawnIdentity<'a> {
    /// `CreateProcessAsUserW` with a restricted primary token (§11.4).
    Token(&'a RestrictedToken),
    /// `CreateProcessW` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`
    /// carrying the AppContainer SID (§11.5); the child runs inside the
    /// container with no capabilities granted.
    AppContainer(&'a AppContainerProfile),
}

/// Spawn `spec` with the restricted primary token `token` (§11.4).
///
/// The child starts suspended when `spec.creation_flags` carries
/// `CREATE_SUSPENDED` (the provider's job-assignment contract). On success
/// the caller owns a [`PreSpawnedChild`]: the supervisor waits, collects
/// and kills through it. On any error every handle created here is closed
/// and no process is left behind.
pub fn spawn_with_token(
    spec: &ProcessSpec,
    token: &RestrictedToken,
) -> Result<PreSpawnedChild, SandboxError> {
    spawn_inner(spec, SpawnIdentity::Token(token))
}

/// Spawn `spec` inside the AppContainer identified by `profile` (§11.5).
///
/// The container is applied via `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`
/// with an empty capability list: no network capability, no brokered
/// access — everything not explicitly granted to the container SID (see
/// [`crate::appcontainer::grant_access`]) is denied by the conjunctive
/// AppContainer access check. Same pipe/suspended/exit-future contract as
/// [`spawn_with_token`].
pub fn spawn_in_appcontainer(
    spec: &ProcessSpec,
    profile: &AppContainerProfile,
) -> Result<PreSpawnedChild, SandboxError> {
    spawn_inner(spec, SpawnIdentity::AppContainer(profile))
}

/// Shared spawn implementation: pipes + inheritance allowlist + attribute
/// list, then process creation under the requested identity.
fn spawn_inner(
    spec: &ProcessSpec,
    identity: SpawnIdentity<'_>,
) -> Result<PreSpawnedChild, SandboxError> {
    if spec.argv.is_empty() {
        return Err(SandboxError::Spawn("empty argv".into()));
    }

    // SAFETY: the whole function follows the documented CreateProcess
    // protocol; every raw handle is owned by a guard from creation until
    // ownership is transferred (disarm) or the guard closes it.
    unsafe {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };

        // 1. Pipes: child ends stay inheritable, parent ends do not.
        let (stdin_read, stdin_write) = create_pipe(&sa)?;
        let stdin_read = HandleGuard(stdin_read);
        let stdin_write = HandleGuard(stdin_write);
        let (stdout_read, stdout_write) = create_pipe(&sa)?;
        let stdout_read = HandleGuard(stdout_read);
        let stdout_write = HandleGuard(stdout_write);
        let (stderr_read, stderr_write) = create_pipe(&sa)?;
        let stderr_read = HandleGuard(stderr_read);
        let stderr_write = HandleGuard(stderr_write);

        for parent_end in [stdin_write.0, stdout_read.0, stderr_read.0] {
            if SetHandleInformation(parent_end, HANDLE_FLAG_INHERIT, 0) == 0 {
                return Err(spawn_err("SetHandleInformation"));
            }
        }

        // 2. Command line (mutable buffer with trailing NUL) + environment.
        let args: Vec<Vec<u16>> = spec.argv.iter().map(|a| wide_arg(a)).collect();
        let mut cmdline_buf = cmdline::quote_command_line(&args).map_err(SandboxError::Spawn)?;
        cmdline_buf.push(0);
        let env_block = cmdline::build_env_block(&spec.env).map_err(SandboxError::Spawn)?;
        let cwd_buf = match &spec.cwd {
            Some(dir) => {
                let wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
                if wide.contains(&0) {
                    return Err(SandboxError::Spawn("cwd contains an interior NUL".into()));
                }
                let mut v = wide;
                v.push(0);
                Some(v)
            }
            None => None,
        };

        // 3. Attribute list: the handle-inheritance allowlist always, plus
        // the AppContainer security capabilities when requested.
        let handle_list: [HANDLE; 3] = [stdin_read.0, stdout_write.0, stderr_write.0];
        let attr_count = match identity {
            SpawnIdentity::Token(_) => 1,
            SpawnIdentity::AppContainer(_) => 2,
        };
        let mut attr_size = 0usize;
        // First call reports the required size (fails with
        // ERROR_INSUFFICIENT_BUFFER by design).
        let _ =
            InitializeProcThreadAttributeList(std::ptr::null_mut(), attr_count, 0, &mut attr_size);
        if attr_size == 0 {
            return Err(spawn_err("InitializeProcThreadAttributeList(size)"));
        }
        let mut attr_buf = vec![0u8; attr_size];
        let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if InitializeProcThreadAttributeList(attr_list, attr_count, 0, &mut attr_size) == 0 {
            return Err(spawn_err("InitializeProcThreadAttributeList"));
        }
        let _attr_guard = AttrListGuard(attr_list);
        if UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handle_list.as_ptr() as *const core::ffi::c_void,
            std::mem::size_of_val(&handle_list),
            std::ptr::null_mut(),
            std::ptr::null(),
        ) == 0
        {
            return Err(spawn_err("UpdateProcThreadAttribute(handle list)"));
        }

        // The SECURITY_CAPABILITIES value must outlive the CreateProcess
        // call, so it lives on this frame (not inside the match below).
        let mut sec_caps = SECURITY_CAPABILITIES {
            AppContainerSid: std::ptr::null_mut(),
            Capabilities: std::ptr::null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        if let SpawnIdentity::AppContainer(profile) = identity {
            sec_caps.AppContainerSid = profile.sid();
            if UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                &sec_caps as *const SECURITY_CAPABILITIES as *const core::ffi::c_void,
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            ) == 0
            {
                return Err(spawn_err(
                    "UpdateProcThreadAttribute(security capabilities)",
                ));
            }
        }

        // 4. Startup info: explicit std handles + the attribute list.
        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = stdin_read.0;
        si.StartupInfo.hStdOutput = stdout_write.0;
        si.StartupInfo.hStdError = stderr_write.0;
        si.lpAttributeList = attr_list;

        // 5. Create the process under the requested identity.
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let flags = spec.creation_flags | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
        let rc = match identity {
            SpawnIdentity::Token(token) => {
                let rc = CreateProcessAsUserW(
                    token.raw_handle(),
                    std::ptr::null(),
                    cmdline_buf.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1, // inherit handles — restricted to the allowlist above
                    flags,
                    env_block.as_ptr() as *const core::ffi::c_void,
                    cwd_buf.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                    &si as *const STARTUPINFOEXW as *const _,
                    &mut pi,
                );
                if rc != 0 {
                    rc
                } else {
                    let err = last_error();
                    if err != ERROR_ACCESS_DENIED && err != ERROR_PRIVILEGE_NOT_HELD {
                        return Err(spawn_err("CreateProcessAsUserW"));
                    }
                    // Fallback for contexts where the caller holds neither
                    // SeAssignPrimaryTokenPrivilege (SYSTEM-only) nor a
                    // working restricted-token exemption — e.g. elevated
                    // interactive admins on CI runners: the Secondary
                    // Logon service performs the spawn (it holds the
                    // privileges) and grants the token access to the
                    // caller's window station/desktop.
                    //
                    // Two honest caveats of this path:
                    // * seclogon rejects STARTUPINFOEX attribute lists
                    //   (ERROR_INVALID_PARAMETER), so the spawn goes
                    //   through a plain STARTUPINFOW — the
                    //   PROC_THREAD_ATTRIBUTE_HANDLE_LIST allowlist does
                    //   NOT apply and the child inherits every inheritable
                    //   handle in this process, not just the three pipe
                    //   ends. The primary AsUser path keeps the allowlist;
                    //   the probe verifies whichever path the host
                    //   actually supports, end-to-end.
                    let mut si_plain: STARTUPINFOW = si.StartupInfo;
                    si_plain.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
                    let rc = CreateProcessWithTokenW(
                        token.raw_handle(),
                        LOGON_WITH_PROFILE,
                        std::ptr::null(),
                        cmdline_buf.as_mut_ptr(),
                        flags & !EXTENDED_STARTUPINFO_PRESENT,
                        env_block.as_ptr() as *const core::ffi::c_void,
                        cwd_buf.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                        &si_plain,
                        &mut pi,
                    );
                    if rc == 0 {
                        let fallback_err = last_error();
                        return Err(SandboxError::Spawn(format!(
                            "CreateProcessAsUserW failed: {err}; \
                             CreateProcessWithTokenW fallback failed: {fallback_err}"
                        )));
                    }
                    rc
                }
            }
            SpawnIdentity::AppContainer(_) => CreateProcessW(
                std::ptr::null(),
                cmdline_buf.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // inherit handles — restricted to the allowlist above
                flags,
                env_block.as_ptr() as *const core::ffi::c_void,
                cwd_buf.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                &si as *const STARTUPINFOEXW as *const _,
                &mut pi,
            ),
        };
        if rc == 0 {
            let context = match identity {
                SpawnIdentity::Token(_) => "CreateProcessAsUserW",
                SpawnIdentity::AppContainer(_) => "CreateProcessW(AppContainer)",
            };
            return Err(spawn_err(context));
        }

        // 6. Hand over: child owns its pipe ends; close our copies plus the
        // thread handle. Parent ends become std Files for the supervisor.
        let process_handle = pi.hProcess;
        let pid = pi.dwProcessId;
        CloseHandle(pi.hThread);
        drop(stdin_read);
        drop(stdout_write);
        drop(stderr_write);
        let stdin_file = std::fs::File::from_raw_handle(stdin_write.disarm());
        let stdout_file = std::fs::File::from_raw_handle(stdout_read.disarm());
        let stderr_file = std::fs::File::from_raw_handle(stderr_read.disarm());

        // 7. Exit future: wait + exit code on the blocking pool. The handle
        // crosses threads as an isize (raw pointers are not Send).
        let process_handle = process_handle as isize;
        let exit: ChildExitFuture = Box::pin(async move {
            let join = tokio::task::spawn_blocking(move || {
                let guard = ProcessHandleGuard(process_handle as HANDLE);
                // SAFETY: the guard owns a valid process handle (the
                // enclosing unsafe block covers this closure lexically).
                let rc = WaitForSingleObject(guard.0, INFINITE);
                if rc == WAIT_FAILED {
                    return Err(format!("WaitForSingleObject failed: {}", last_error()));
                }
                let mut code = 0u32;
                if GetExitCodeProcess(guard.0, &mut code) == 0 {
                    return Err(format!("GetExitCodeProcess failed: {}", last_error()));
                }
                Ok(code as i32)
            })
            .await;
            match join {
                Ok(Ok(code)) => ChildExit::Exited(ExitInfo::from_exit_code(code)),
                Ok(Err(msg)) => ChildExit::WaitFailed(msg),
                Err(e) => ChildExit::WaitFailed(format!("wait task failed: {e}")),
            }
        });

        Ok(PreSpawnedChild {
            pid,
            exit,
            stdin: Some(stdin_file),
            stdout: stdout_file,
            stderr: stderr_file,
        })
    }
}

/// Minimal environment for probe/test children spawned through this
/// module. Two Win32 contract details force this exact set:
///
/// * `CreateProcess*` rejects a custom environment block without
///   `SystemRoot` (`ERROR_ENVVAR_NOT_FOUND`, 203);
/// * AppContainer creation (`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`)
///   expands `LOCALAPPDATA`/`USERPROFILE` **from the child's block** to
///   build the container's private storage paths — a block without them
///   fails with 203 as well (Windows rewrites the values into the
///   container's `Packages\…\AC` folders for the child).
///
/// Values come from the host environment (never the whole host env, §5.4)
/// with documented fallbacks.
pub fn minimal_child_env() -> Vec<(String, String)> {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let host = |key: &str, fallback: String| std::env::var(key).unwrap_or(fallback);
    let user_profile = host("USERPROFILE", "C:\\Users\\Default".into());
    let local_app_data = host("LOCALAPPDATA", format!("{user_profile}\\AppData\\Local"));
    let app_data = host("APPDATA", format!("{user_profile}\\AppData\\Roaming"));
    let temp = host("TEMP", format!("{user_profile}\\AppData\\Local\\Temp"));
    vec![
        ("SystemRoot".into(), system_root.clone()),
        ("windir".into(), system_root.clone()),
        ("SystemDrive".into(), host("SystemDrive", "C:".into())),
        (
            "PATH".into(),
            format!("{system_root}\\System32;{system_root}"),
        ),
        (
            "COMSPEC".into(),
            format!("{system_root}\\system32\\cmd.exe"),
        ),
        (
            "PATHEXT".into(),
            host("PATHEXT", ".COM;.EXE;.BAT;.CMD".into()),
        ),
        ("USERPROFILE".into(), user_profile),
        ("LOCALAPPDATA".into(), local_app_data),
        ("APPDATA".into(), app_data),
        ("TMP".into(), temp.clone()),
        ("TEMP".into(), temp),
    ]
}

/// Functional verification for the probe (§2.6): spawn a trivial child
/// *with the restricted token* through the real pipe path and require exit
/// code 0. Runs the wait on the current async runtime.
pub async fn verify_restricted_spawn(token: &RestrictedToken) -> Result<(), SandboxError> {
    let mut spec = ProcessSpec::new("cmd.exe").arg("/C").arg("exit 0");
    spec.env = minimal_child_env();
    let child = spawn_with_token(&spec, token)?;
    let waited = tokio::time::timeout(std::time::Duration::from_secs(15), child.exit).await;
    match waited {
        Ok(ChildExit::Exited(info)) if info.exit_code == Some(0) => Ok(()),
        Ok(ChildExit::Exited(info)) => Err(SandboxError::Isolation(format!(
            "restricted-token probe child exited with {:?} (expected 0)",
            info.exit_code
        ))),
        Ok(ChildExit::WaitFailed(msg)) => Err(SandboxError::Isolation(format!(
            "restricted-token probe child wait failed: {msg}"
        ))),
        Err(_) => Err(SandboxError::Isolation(
            "restricted-token probe child did not exit within 15s".into(),
        )),
    }
}
