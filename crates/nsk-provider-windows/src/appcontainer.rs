//! AppContainer machinery (§11.5) — profile lifecycle, container spawn
//! support and **real security verification**.
//!
//! AppContainer is the Windows mechanism for filesystem/network/resource
//! access isolation. The design document is explicit (§11.5): its isolation
//! boundary **must be confirmed by real security testing** before it may be
//! relied on. This module therefore provides two layers:
//!
//! * **Machinery** — [`AppContainerProfile`] (create/open/derive/delete via
//!   `userenv.dll`), [`grant_access`] (append an allow ACE for the
//!   container SID to a path's DACL) and [`process_token_is_appcontainer`]
//!   (token fact query). Spawning *inside* a container lives in
//!   [`crate::spawn::spawn_in_appcontainer`] (`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`).
//! * **Verification** — [`verify_appcontainer_spawn`], the probe-level gate:
//!   create a throwaway profile, spawn a suspended child inside the
//!   container, require its token to be an AppContainer token *and* a file
//!   write outside the granted scope to be denied. The full boundary suite
//!   (granted-scope write, loopback network denial) lives in the
//!   `appcontainer_windows` integration tests (Windows CI).
//!
//! The isolation *capability* fields stay `Unsupported` until the verified
//! boundary is wired into policy enforcement — §11.5 forbids claiming an
//! unverified boundary, and the fail-closed posture (§2.4) forbids claiming
//! an unwired one.

use nsk_core::error::SandboxError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::PSID;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppContainerFacts {
    /// The current process runs inside an AppContainer.
    pub in_appcontainer: bool,
    /// The caller token is elevated (admin) — recorded for diagnostics,
    /// never treated as a capability claim.
    pub caller_elevated: bool,
}

/// Query the AppContainer facts of the current process.
///
/// # Errors
/// Win32 token query failures (surfaced honestly, never defaulted).
pub fn detect() -> Result<AppContainerFacts, SandboxError> {
    let in_appcontainer = is_current_process_in_appcontainer()?;
    let caller_elevated = crate::token::RestrictedToken::caller_is_elevated()?;
    Ok(AppContainerFacts {
        in_appcontainer,
        caller_elevated,
    })
}

/// `GetTokenInformation(TokenIsAppContainer)` on an open token handle.
fn token_is_appcontainer(token: HANDLE) -> Result<bool, SandboxError> {
    use windows_sys::Win32::Security::GetTokenInformation;

    // SAFETY: single u32 query; the caller owns the token handle.
    unsafe {
        const TOKEN_IS_APP_CONTAINER: i32 = 29;
        let mut value: u32 = 0;
        let mut ret_len = 0u32;
        let rc = GetTokenInformation(
            token,
            TOKEN_IS_APP_CONTAINER,
            &mut value as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        );
        if rc == 0 {
            return Err(SandboxError::Isolation(format!(
                "GetTokenInformation(TokenIsAppContainer) failed: {}",
                crate::token::last_error()
            )));
        }
        Ok(value != 0)
    }
}

/// `GetTokenInformation(TokenIsAppContainer)` for the process token.
fn is_current_process_in_appcontainer() -> Result<bool, SandboxError> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: single query on the process token; handle closed on all paths.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        let rc = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token);
        if rc == 0 {
            return Err(SandboxError::Isolation(format!(
                "OpenProcessToken failed: {}",
                crate::token::last_error()
            )));
        }
        let result = token_is_appcontainer(token);
        CloseHandle(token);
        result
    }
}

/// Is the process `pid` running inside an AppContainer? Used by the
/// verification flow to confirm the *child* token fact while the child is
/// still suspended (the fact cannot be spoofed by the child itself).
///
/// # Errors
/// `OpenProcess` / token query failures.
pub fn process_token_is_appcontainer(pid: u32) -> Result<bool, SandboxError> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // SAFETY: documented OpenProcess/OpenProcessToken protocol; both
    // handles are closed on all paths.
    unsafe {
        let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc.is_null() {
            return Err(SandboxError::Isolation(format!(
                "OpenProcess({pid}) failed: {}",
                crate::token::last_error()
            )));
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let rc = OpenProcessToken(proc, TOKEN_QUERY, &mut token);
        CloseHandle(proc);
        if rc == 0 {
            return Err(SandboxError::Isolation(format!(
                "OpenProcessToken(pid {pid}) failed: {}",
                crate::token::last_error()
            )));
        }
        let result = token_is_appcontainer(token);
        CloseHandle(token);
        result
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn isolation_err(context: &str, hr: i32) -> SandboxError {
    SandboxError::Isolation(format!(
        "{context} failed: HRESULT {:#010x} (Win32 error {})",
        hr as u32,
        hr as u32 & 0xFFFF
    ))
}

/// An AppContainer profile: a named isolation identity whose SID scopes
/// filesystem/registry/network access checks for container processes.
///
/// The SID is owned (freed with `FreeSid` on drop); the *profile* itself is
/// machine state removed only by an explicit [`AppContainerProfile::delete`]
/// — never implicitly, so a profile shared by concurrent sandboxes is not
/// pulled from under them.
#[derive(Debug)]
pub struct AppContainerProfile {
    name: String,
    sid: PSID,
}

// SAFETY: the SID buffer is read-only after creation and freed exactly
// once in Drop; Win32 SID APIs are thread-safe on valid SIDs.
unsafe impl Send for AppContainerProfile {}
unsafe impl Sync for AppContainerProfile {}

impl AppContainerProfile {
    /// Validate a profile name against the documented AppContainer name
    /// rules (≤ 50 chars, letters/digits/`.`/`-` only) so bad names fail
    /// here instead of as an opaque `E_INVALIDARG`.
    fn validate_name(name: &str) -> Result<(), SandboxError> {
        let valid = !name.is_empty()
            && name.len() <= 50
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        if valid {
            Ok(())
        } else {
            Err(SandboxError::Isolation(format!(
                "invalid AppContainer profile name {name:?}: 1-50 chars, \
                 letters/digits/'.'/'-' only"
            )))
        }
    }

    /// Create the profile, or open it if it already exists
    /// (`HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)` → derive the SID, which
    /// is name-deterministic).
    ///
    /// # Errors
    /// Win32 failure from `CreateAppContainerProfile` (e.g. access denied
    /// on hosts where profile creation is not permitted) — surfaced
    /// honestly so the probe reports the boundary as unverified.
    pub fn create_or_open(name: &str) -> Result<Self, SandboxError> {
        use windows_sys::Win32::Security::Isolation::CreateAppContainerProfile;

        Self::validate_name(name)?;
        let wide_name = wide(name);
        // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS).
        const ALREADY_EXISTS: u32 = 0x8007_00B7;
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: documented protocol; on success the returned SID is owned
        // by the returned struct (FreeSid in Drop).
        let hr = unsafe {
            CreateAppContainerProfile(
                wide_name.as_ptr(),
                wide_name.as_ptr(),
                wide_name.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr == 0 {
            return Ok(Self {
                name: name.to_string(),
                sid,
            });
        }
        if hr as u32 == ALREADY_EXISTS {
            return Self::derive(name);
        }
        Err(isolation_err(
            &format!("CreateAppContainerProfile({name})"),
            hr,
        ))
    }

    /// Derive the SID of an existing (or previously existing) profile name
    /// without creating anything. SID derivation is name-deterministic.
    ///
    /// # Errors
    /// Win32 failure from `DeriveAppContainerSidFromAppContainerName`.
    pub fn derive(name: &str) -> Result<Self, SandboxError> {
        use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;

        Self::validate_name(name)?;
        let wide_name = wide(name);
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: documented protocol; the returned SID is owned by the
        // returned struct (FreeSid in Drop).
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wide_name.as_ptr(), &mut sid) };
        if hr != 0 {
            return Err(isolation_err(
                &format!("DeriveAppContainerSidFromAppContainerName({name})"),
                hr,
            ));
        }
        Ok(Self {
            name: name.to_string(),
            sid,
        })
    }

    /// The AppContainer SID (borrowed; valid for the profile's lifetime).
    pub fn sid(&self) -> PSID {
        self.sid
    }

    /// The profile name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The SID in `S-1-15-2-…` string form (diagnostics, ACL tooling).
    ///
    /// # Errors
    /// `ConvertSidToStringSidW` failure.
    pub fn sid_string(&self) -> Result<String, SandboxError> {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

        // SAFETY: documented protocol; the returned string buffer is read
        // then freed with LocalFree on all paths.
        unsafe {
            let mut buf: windows_sys::core::PWSTR = std::ptr::null_mut();
            if ConvertSidToStringSidW(self.sid, &mut buf) == 0 {
                return Err(SandboxError::Isolation(format!(
                    "ConvertSidToStringSidW failed: {}",
                    crate::token::last_error()
                )));
            }
            let mut len = 0usize;
            while *buf.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(buf, len));
            LocalFree(buf as _);
            Ok(s)
        }
    }

    /// Remove the profile from the machine (`DeleteAppContainerProfile`).
    /// The SID stays valid (it is name-derived) until this struct drops.
    ///
    /// # Errors
    /// Win32 failure from `DeleteAppContainerProfile`.
    pub fn delete(&self) -> Result<(), SandboxError> {
        use windows_sys::Win32::Security::Isolation::DeleteAppContainerProfile;

        let wide_name = wide(&self.name);
        // SAFETY: documented protocol; the name outlives the call.
        let hr = unsafe { DeleteAppContainerProfile(wide_name.as_ptr()) };
        if hr != 0 {
            return Err(isolation_err(
                &format!("DeleteAppContainerProfile({})", self.name),
                hr,
            ));
        }
        Ok(())
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        use windows_sys::Win32::Security::FreeSid;
        // SAFETY: the SID is owned exclusively by this struct.
        unsafe { FreeSid(self.sid) };
    }
}

/// Grant the profile's AppContainer SID read/write/execute access to
/// `path`:
///
/// 1. an allow ACE appended to the path's **existing** DACL (never
///    replacing it, so existing principals keep their access), and
/// 2. a **Low mandatory-integrity label** (inheritable, no-write-up
///    policy) on the path.
///
/// Both halves are required for a container child to write here.
/// AppContainer access checks are conjunctive — the caller's normal
/// identity check *and* a second check against the container SID +
/// capabilities must both pass — so without the ACE the child is denied
/// even on paths its user owns (which is exactly what the security
/// verification asserts). And container processes run at Low integrity,
/// where the default mandatory policy blocks writes to the Medium-IL
/// objects a fresh directory is, regardless of the DACL. Lowering the
/// label of an object we own needs no `SeRelabelPrivilege` (that right
/// only gates raising labels above the caller's own level).
///
/// # Errors
/// Win32 failures from the `Get/SetNamedSecurityInfo` / ACL protocol.
pub fn grant_access(
    path: &std::path::Path,
    profile: &AppContainerProfile,
) -> Result<(), SandboxError> {
    let sid = profile.sid();
    use windows_sys::Win32::Foundation::{GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAceEx, AddAce, AddMandatoryAce,
        AllocateAndInitializeSid, DACL_SECURITY_INFORMATION, FreeSid, GetAce, GetLengthSid,
        InitializeAcl, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SECURITY_MANDATORY_LABEL_AUTHORITY,
    };

    const OBJECT_INHERIT_ACE: u32 = 0x1;
    const CONTAINER_INHERIT_ACE: u32 = 0x2;
    // SECURITY_MANDATORY_LOW_RID / SYSTEM_MANDATORY_LABEL_NO_WRITE_UP are
    // not exported by windows-sys.
    const SECURITY_MANDATORY_LOW_RID: u32 = 0x1000;
    const SYSTEM_MANDATORY_LABEL_NO_WRITE_UP: u32 = 0x1;

    fn acl_err(context: &str, rc: u32) -> SandboxError {
        SandboxError::Isolation(format!("{context} failed: Win32 error {rc}"))
    }

    let wide_path: Vec<u16> = {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };

    // SAFETY: documented Get/SetNamedSecurityInfo + ACL protocol; the
    // security descriptor returned by GetNamedSecurityInfo is LocalFree'd
    // by the guard on all paths, and every API return is checked.
    unsafe {
        let mut old_dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old_dacl,
            std::ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 {
            return Err(acl_err("GetNamedSecurityInfoW", rc));
        }
        struct SdGuard(PSECURITY_DESCRIPTOR);
        impl Drop for SdGuard {
            fn drop(&mut self) {
                // SAFETY: GetNamedSecurityInfo hands the descriptor to the
                // caller to free with LocalFree.
                unsafe { LocalFree(self.0 as _) };
            }
        }
        let _sd_guard = SdGuard(sd);
        if old_dacl.is_null() {
            // A NULL DACL grants everyone everything; adding an ACE would
            // *restrict* it. Refuse instead of silently changing semantics.
            return Err(SandboxError::Isolation(format!(
                "{} has a NULL DACL; refusing to modify it",
                path.display()
            )));
        }

        // New DACL = [container allow ACE] + [every existing ACE].
        let old = &*old_dacl;
        let sid_len = GetLengthSid(sid) as usize;
        // Generous upper bound for the grant ACE: fixed part + full SID.
        let ace_len = std::mem::size_of::<ACCESS_ALLOWED_ACE>() + sid_len;
        let mut buf = vec![0u8; old.AclSize as usize + ace_len];
        let new_dacl = buf.as_mut_ptr() as *mut ACL;
        if InitializeAcl(new_dacl, buf.len() as u32, ACL_REVISION) == 0 {
            return Err(acl_err("InitializeAcl", crate::token::last_error()));
        }
        if AddAccessAllowedAceEx(
            new_dacl,
            ACL_REVISION,
            CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
            GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE,
            sid,
        ) == 0
        {
            return Err(acl_err("AddAccessAllowedAceEx", crate::token::last_error()));
        }
        for i in 0..old.AceCount {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            if GetAce(old_dacl, i as u32, &mut ace) == 0 {
                return Err(acl_err("GetAce", crate::token::last_error()));
            }
            let ace_size = (*(ace as *const windows_sys::Win32::Security::ACE_HEADER)).AceSize;
            // Append after the ACEs already added (grant ACE + i copies).
            if AddAce(new_dacl, ACL_REVISION, i as u32 + 1, ace, ace_size as u32) == 0 {
                return Err(acl_err("AddAce", crate::token::last_error()));
            }
        }

        let rc = SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null_mut(),
        );
        if rc != 0 {
            return Err(acl_err("SetNamedSecurityInfoW", rc));
        }

        // Second half of the grant: a Low mandatory-integrity label so the
        // (Low IL) container child passes the no-write-up mandatory check
        // that sits in front of the DACL. Fresh directories carry the
        // default Medium label, which would deny the write even with the
        // ACE above.
        let mut low_sid: windows_sys::Win32::Security::PSID = std::ptr::null_mut();
        if AllocateAndInitializeSid(
            &SECURITY_MANDATORY_LABEL_AUTHORITY,
            1,
            SECURITY_MANDATORY_LOW_RID,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut low_sid,
        ) == 0
        {
            return Err(acl_err(
                "AllocateAndInitializeSid(low label)",
                crate::token::last_error(),
            ));
        }
        struct SidGuard(windows_sys::Win32::Security::PSID);
        impl Drop for SidGuard {
            fn drop(&mut self) {
                // SAFETY: AllocateAndInitializeSid hands ownership to us.
                unsafe { FreeSid(self.0) };
            }
        }
        let _low_guard = SidGuard(low_sid);

        // A SACL holding exactly one mandatory-label ACE; fresh user
        // directories carry no explicit SACL, so replacing it loses
        // nothing.
        let mut sacl_buf =
            vec![0u8; std::mem::size_of::<ACL>() + std::mem::size_of::<ACCESS_ALLOWED_ACE>() + 32];
        let sacl = sacl_buf.as_mut_ptr() as *mut ACL;
        if InitializeAcl(sacl, sacl_buf.len() as u32, ACL_REVISION) == 0 {
            return Err(acl_err("InitializeAcl(sacl)", crate::token::last_error()));
        }
        if AddMandatoryAce(
            sacl,
            ACL_REVISION,
            CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
            low_sid,
        ) == 0
        {
            return Err(acl_err("AddMandatoryAce", crate::token::last_error()));
        }
        let rc = SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            sacl,
        );
        if rc != 0 {
            return Err(acl_err("SetNamedSecurityInfoW(label)", rc));
        }
        Ok(())
    }
}

/// Functional security verification of the AppContainer boundary (§11.5),
/// used by the capability probe.
///
/// Steps, all through the real machinery (never simulated):
///
/// 1. create a throwaway profile (unique per caller process),
/// 2. create a granted scope (fresh user-owned directory that receives
///    [`grant_access`]), a second granted scope reachable only through
///    `..`, and a denied scope (a sibling that receives nothing),
/// 3. spawn a *suspended* `cmd` child with the granted scope as its CWD
///    and have it write a marker with a relative file name — the positive
///    control; while suspended the parent queries its token and requires
///    `TokenIsAppContainer` (the child cannot spoof it),
/// 4. require the marker to exist (otherwise the machinery is broken and
///    a missing out-of-scope file would mean nothing),
/// 5. write through `..` into the granted sibling and require success —
///    the same relative form the denial uses, proving parent traversal
///    works so the denial is attributable to the missing grant,
/// 6. spawn a child the same way and have it attempt that write into the
///    denied scope; require the file to be absent and the child to report
///    a non-zero exit.
///
/// Inline `cmd /C` commands with the CWD under test are used instead of a
/// batch script: with an ungranted CWD, `cmd /C <script.bat>` was refused
/// with "Access is denied." even though `type` read the same script
/// (Windows CI, 2026-11-30). Inline relative commands avoid that failure
/// mode and the command-line quoting layer too (cmd does not follow
/// MSVCRT quote rules).
///
/// Any failure is returned honestly; the caller reports the boundary as
/// unverified and keeps every dependent capability `Unsupported`
/// (fail-closed, §2.4).
pub async fn verify_appcontainer_spawn() -> Result<(), SandboxError> {
    // Unique per probe call: concurrent probes in one process (several
    // provider instances) must not race on create/delete of one profile.
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = format!("nsk.sandbox.probe.{}.{}", std::process::id(), seq);
    let profile = AppContainerProfile::create_or_open(&name)?;
    let result = verify_inner(&profile).await;
    // The profile is throwaway probe state; removal failure is not a
    // boundary failure, so it is not propagated over the real result.
    let _ = profile.delete();
    result
}

async fn verify_inner(profile: &AppContainerProfile) -> Result<(), SandboxError> {
    let unique = format!(
        "{}-{}",
        std::process::id(),
        profile.name().rsplit('.').next().unwrap_or("0")
    );

    // The forbidden target: a fresh user-owned directory whose DACL grants
    // neither this container SID nor ALL APPLICATION PACKAGES — the
    // container write must be denied.
    let denied_dir = std::env::temp_dir().join(format!("nsk-ac-probe-denied-{unique}"));
    let denied_name = denied_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    std::fs::create_dir_all(&denied_dir).map_err(|e| {
        SandboxError::Isolation(format!("probe dir {} unusable: {e}", denied_dir.display()))
    })?;

    // The granted scope: the child's CWD and the target of the positive
    // control write. A grant the child provably uses is what makes the
    // out-of-scope denial below meaningful.
    let granted_dir = std::env::temp_dir().join(format!("nsk-ac-probe-granted-{unique}"));
    // A second granted directory, reachable only through `..` — the same
    // relative form the denial uses. Writing here must succeed, which
    // proves parent traversal works and pins the denial on the missing
    // grant, not on an unresolvable path.
    let granted_sibling = std::env::temp_dir().join(format!("nsk-ac-probe-granted2-{unique}"));
    let granted_sibling_name = granted_sibling
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cleanup = |dirs: &[&std::path::PathBuf]| {
        for d in dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    };
    if let Err(e) = std::fs::create_dir_all(&granted_dir) {
        cleanup(&[&denied_dir]);
        return Err(SandboxError::Isolation(format!(
            "probe dir {} unusable: {e}",
            granted_dir.display()
        )));
    }
    if let Err(e) = std::fs::create_dir_all(&granted_sibling) {
        cleanup(&[&denied_dir, &granted_dir]);
        return Err(SandboxError::Isolation(format!(
            "probe dir {} unusable: {e}",
            granted_sibling.display()
        )));
    }
    if let Err(e) = grant_access(&granted_dir, profile) {
        cleanup(&[&denied_dir, &granted_dir, &granted_sibling]);
        return Err(e);
    }
    if let Err(e) = grant_access(&granted_sibling, profile) {
        cleanup(&[&denied_dir, &granted_dir, &granted_sibling]);
        return Err(e);
    }

    let marker = granted_dir.join("ran.tmp");
    let sibling_marker = granted_sibling.join("ran2.tmp");
    let denied_target = denied_dir.join("probe.tmp");

    // Positive control first: the same command form and CWD the denial
    // step uses, but writing inside the granted scope.
    let positive_exit = match run_container_child(profile, &granted_dir, "echo nsk>ran.tmp").await {
        Ok(code) => code,
        Err(e) => {
            cleanup(&[&denied_dir, &granted_dir, &granted_sibling]);
            return Err(e);
        }
    };
    if positive_exit != Some(0) || !marker.exists() {
        cleanup(&[&denied_dir, &granted_dir, &granted_sibling]);
        return Err(SandboxError::Isolation(format!(
            "AppContainer child failed to write inside its *granted* scope (exit \
             {positive_exit:?}) — the probe machinery (grant, cwd or command) is broken, so \
             the denial result would be meaningless"
        )));
    }

    // Second control: the same `..`-relative form the denial uses, aimed
    // at a granted sibling. If this fails, `..` resolution (not the
    // boundary) is what the denial would have measured.
    let sibling_exit = match run_container_child(
        profile,
        &granted_dir,
        &format!("echo nsk>..\\{granted_sibling_name}\\ran2.tmp"),
    )
    .await
    {
        Ok(code) => code,
        Err(e) => {
            cleanup(&[&denied_dir, &granted_dir, &granted_sibling]);
            return Err(e);
        }
    };
    if sibling_exit != Some(0) || !sibling_marker.exists() {
        cleanup(&[&denied_dir, &granted_dir, &granted_sibling]);
        return Err(SandboxError::Isolation(format!(
            "AppContainer child failed to write into a *granted* sibling through `..` (exit \
             {sibling_exit:?}) — the probe machinery (grant, cwd or traversal) is broken, so \
             the denial result would be meaningless"
        )));
    }

    // The security assertion: the same write one directory up, into a
    // sibling the container SID was never granted, must be refused.
    let denied_exit = match run_container_child(
        profile,
        &granted_dir,
        &format!("echo nsk>..\\{denied_name}\\probe.tmp"),
    )
    .await
    {
        Ok(code) => code,
        Err(e) => {
            cleanup(&[&denied_dir, &granted_dir, &granted_sibling]);
            return Err(e);
        }
    };
    let denied_write_happened = denied_target.exists();
    cleanup(&[&denied_dir, &granted_dir, &granted_sibling]);

    if denied_write_happened {
        return Err(SandboxError::Isolation(
            "AppContainer child wrote outside its granted scope — the isolation boundary is \
             NOT enforced on this host"
                .into(),
        ));
    }
    match denied_exit {
        // Exit 0 without a file would mean the write was silently skipped,
        // leaving the probe result ambiguous — refuse to call it verified.
        Some(0) => Err(SandboxError::Isolation(
            "AppContainer child's out-of-scope write reported success (exit 0) but produced \
             no file — the probe result is ambiguous"
                .into(),
        )),
        Some(_) => Ok(()),
        None => Err(SandboxError::Isolation(
            "AppContainer child's out-of-scope write exit code is unavailable — the probe \
             result is ambiguous"
                .into(),
        )),
    }
}

/// Run one `cmd /C <cmd>` child inside the container with `cwd`.
///
/// The child starts suspended; the parent requires its token to report
/// `TokenIsAppContainer` before the first instruction runs (the child
/// cannot spoof it), then resumes it, waits and returns its exit code. The
/// child is resumed and reaped on every path, so a token mismatch cannot
/// leave a suspended process behind.
async fn run_container_child(
    profile: &AppContainerProfile,
    cwd: &std::path::Path,
    cmd: &str,
) -> Result<Option<i32>, SandboxError> {
    use nsk_supervisor::monitor::ChildExit;
    use nsk_supervisor::process::ProcessSpec;

    let mut spec = ProcessSpec::new("cmd.exe").arg("/C").arg(cmd);
    // The granted dir is the child's CWD: probe writes then use plain
    // relative names (no command-line quoting, no batch file).
    spec.cwd = Some(cwd.to_path_buf());
    // CreateProcess rejects a custom environment block without SystemRoot
    // (ERROR_ENVVAR_NOT_FOUND, 203) — even for a trivial probe child.
    spec.env = crate::spawn::minimal_child_env();
    spec.creation_flags = crate::CREATE_SUSPENDED;
    let child = crate::spawn::spawn_in_appcontainer(&spec, profile)?;
    // Token fact first (child still suspended — no race with exit).
    let token_fact = process_token_is_appcontainer(child.pid);
    let _ = crate::job::resume_process_threads(child.pid);
    let waited = tokio::time::timeout(std::time::Duration::from_secs(15), child.exit).await;
    if !token_fact? {
        return Err(SandboxError::Isolation(
            "child spawned with SECURITY_CAPABILITIES but its token is not an AppContainer \
             token"
                .into(),
        ));
    }
    match waited {
        Ok(ChildExit::Exited(info)) => Ok(info.exit_code),
        Ok(ChildExit::WaitFailed(msg)) => Err(SandboxError::Isolation(format!(
            "AppContainer probe child wait failed: {msg}"
        ))),
        Err(_) => Err(SandboxError::Isolation(
            "AppContainer probe child did not exit within 15s".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn detection_succeeds_and_is_specific() {
        if !cfg!(windows) {
            return;
        }
        let facts = detect().expect("detection must not fail on a healthy host");
        // CI runners are not AppContainers.
        assert!(!facts.in_appcontainer);
        // The fact must be reproducible.
        let again = detect().expect("detection is deterministic");
        assert_eq!(facts, again);
    }

    #[test]
    fn profile_names_are_validated() {
        if !cfg!(windows) {
            return;
        }
        for bad in ["", "has space", "has_underscore", "has/slash"] {
            assert!(
                AppContainerProfile::create_or_open(bad).is_err(),
                "{bad:?} must be rejected before reaching Win32"
            );
        }
    }
}
