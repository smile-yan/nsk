//! Restricted Token machinery (§11.4) — Windows implementation.
//!
//! This module owns the token side of reduced-privilege process creation:
//! duplicating the caller's primary token and deriving a restricted token
//! with `DISABLE_MAX_PRIVILEGE` (every privilege removed except
//! `SeChangeNotifyPrivilege`, per the Win32 contract) plus a restricting
//! SID list (own user/logon SIDs + Everyone/Users/RESTRICTED — see
//! [`RestrictedSids`]' docs for why both halves matter).
//!
//! Process creation *with* the token lives in [`crate::spawn`]
//! (`CreateProcessAsUserW` + self-managed pipes + handle-inheritance
//! allowlist); the probe verifies the combined path functionally before
//! `privilege_dropping` is reported `Available` (§2.6).

use nsk_core::error::SandboxError;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, DuplicateTokenEx,
    FreeSid, GetTokenInformation, SECURITY_NT_AUTHORITY, SECURITY_WORLD_SID_AUTHORITY,
    SID_AND_ATTRIBUTES, SecurityAnonymous, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_ELEVATION,
    TOKEN_GROUPS, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenLogonSid, TokenPrimary,
    TokenPrivileges, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

// TokenElevation information class (i32 per the GetTokenInformation ABI).
const TOKEN_INFO_ELEVATION: i32 = 20;

// Well-known RIDs (not exported by windows-sys).
const SECURITY_WORLD_RID: u32 = 0; // S-1-1-0 Everyone
const SECURITY_RESTRICTED_CODE_RID: u32 = 12; // S-1-5-12 RESTRICTED
const SECURITY_BUILTIN_DOMAIN_RID: u32 = 32; // S-1-5-32 BUILTIN
const DOMAIN_ALIAS_RID_USERS: u32 = 544; // S-1-5-32-545 Users

/// A restricted primary token derived from the caller's process token.
#[derive(Debug)]
pub struct RestrictedToken {
    handle: HANDLE,
}

// SAFETY: token handles are usable from other threads.
unsafe impl Send for RestrictedToken {}
unsafe impl Sync for RestrictedToken {}

impl RestrictedToken {
    /// Derive a restricted primary token with all privileges removed from
    /// the current process token (Win32 keeps `SeChangeNotifyPrivilege`).
    ///
    /// `CreateRestrictedToken` requires no special privilege, so this
    /// works for ordinary user processes (probed/verified, not assumed).
    pub fn from_current_process() -> Result<Self, SandboxError> {
        // Best effort: CreateProcessAsUserW needs SeIncreaseQuotaPrivilege
        // (and SeAssignPrimaryTokenPrivilege unless its restricted-token
        // exemption applies). Both are held-but-disabled in a default
        // elevated admin token; enabling them here is harmless where the
        // spawn needs neither, and the probe verifies the combined path
        // end-to-end regardless. Failures are ignored on purpose — a
        // caller without these privileges (standard user) relies on the
        // documented exemption instead.
        enable_privileges_best_effort(&[
            windows_sys::Win32::Security::SE_INCREASE_QUOTA_NAME,
            windows_sys::Win32::Security::SE_ASSIGNPRIMARYTOKEN_NAME,
        ]);

        // SAFETY: standard token query/duplicate protocol; every handle is
        // closed on all error paths and the final handle is owned by the
        // returned struct (closed in Drop).
        unsafe {
            let mut current: HANDLE = std::ptr::null_mut();
            let rc = OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &mut current,
            );
            if rc == 0 {
                return Err(SandboxError::Isolation(format!(
                    "OpenProcessToken failed: {}",
                    last_error()
                )));
            }

            // The restricting-SID list must be built while the source
            // token handle is still open (user/logon SIDs are queried
            // from it).
            let restricting = RestrictingSids::from_token(current)?;

            let mut duplicated: HANDLE = std::ptr::null_mut();
            let rc = DuplicateTokenEx(
                current,
                TOKEN_QUERY | TOKEN_DUPLICATE,
                std::ptr::null_mut(),
                SecurityAnonymous,
                TokenPrimary,
                &mut duplicated,
            );
            CloseHandle(current);
            if rc == 0 {
                return Err(SandboxError::Isolation(format!(
                    "DuplicateTokenEx failed: {}",
                    last_error()
                )));
            }

            let mut restricted: HANDLE = std::ptr::null_mut();
            let rc = CreateRestrictedToken(
                duplicated,
                DISABLE_MAX_PRIVILEGE,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                restricting.attrs.len() as u32,
                restricting.attrs.as_ptr(),
                &mut restricted,
            );
            CloseHandle(duplicated);
            if rc == 0 {
                return Err(SandboxError::Isolation(format!(
                    "CreateRestrictedToken failed: {}",
                    last_error()
                )));
            }

            // CreateRestrictedToken's output handle access mask is
            // underspecified (observed to mirror the *source* handle,
            // which lacks TOKEN_ASSIGN_PRIMARY). CreateProcessAsUserW
            // checks TOKEN_ASSIGN_PRIMARY on the token handle and fails
            // with ERROR_ACCESS_DENIED (5) without it, so re-duplicate
            // with the exact mask the spawn path needs instead of relying
            // on undocumented inheritance.
            let mut spawn_ready: HANDLE = std::ptr::null_mut();
            let rc = DuplicateTokenEx(
                restricted,
                TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
                std::ptr::null_mut(),
                SecurityAnonymous,
                TokenPrimary,
                &mut spawn_ready,
            );
            CloseHandle(restricted);
            if rc == 0 {
                return Err(SandboxError::Isolation(format!(
                    "DuplicateTokenEx(spawn-ready) failed: {}",
                    last_error()
                )));
            }
            Ok(Self {
                handle: spawn_ready,
            })
        }
    }

    /// Count of privileges still enabled in the token (at most
    /// `SeChangeNotifyPrivilege` after `DISABLE_MAX_PRIVILEGE`).
    pub fn enabled_privileges(&self) -> Result<usize, SandboxError> {
        // SAFETY: query protocol with a grow-once buffer; the returned
        // buffer is read before being freed.
        unsafe {
            let mut len = 0u32;
            let _ = GetTokenInformation(
                self.handle,
                TokenPrivileges,
                std::ptr::null_mut(),
                0,
                &mut len,
            );
            let mut buf = vec![0u8; len as usize];
            let rc = GetTokenInformation(
                self.handle,
                TokenPrivileges,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                len,
                &mut len,
            );
            if rc == 0 {
                return Err(SandboxError::Isolation(format!(
                    "GetTokenInformation(TokenPrivileges) failed: {}",
                    last_error()
                )));
            }
            let privileges = &*(buf.as_ptr() as *const TOKEN_PRIVILEGES);
            let count = privileges.PrivilegeCount as usize;
            let entries = std::slice::from_raw_parts(privileges.Privileges.as_ptr(), count);
            Ok(entries
                .iter()
                .filter(|p| (p.Attributes & 2) != 0) // SE_PRIVILEGE_ENABLED
                .count())
        }
    }

    /// Is the *caller* running elevated? (Informative for diagnostics; a
    /// restricted token does not de-elevate, it disables privileges.)
    pub fn caller_is_elevated() -> Result<bool, SandboxError> {
        // SAFETY: single u32 query on the process token.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            let rc = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token);
            if rc == 0 {
                return Err(SandboxError::Isolation(format!(
                    "OpenProcessToken failed: {}",
                    last_error()
                )));
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len = 0u32;
            let rc = GetTokenInformation(
                token,
                TOKEN_INFO_ELEVATION,
                &mut elevation as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            if rc == 0 {
                return Err(SandboxError::Isolation(format!(
                    "GetTokenInformation(TokenElevation) failed: {}",
                    last_error()
                )));
            }
            Ok(elevation.TokenIsElevated != 0)
        }
    }

    /// Raw handle (used by [`crate::spawn`] for `CreateProcessAsUserW`).
    pub fn raw_handle(&self) -> HANDLE {
        self.handle
    }
}

/// Which spawn-relevant privileges the *caller* token holds (present in
/// the token, whether enabled or not), as a human-readable diagnostic
/// string. Hardened hosts (e.g. CI runners whose worker tokens are
/// privilege-stripped) make restricted-token spawn impossible through any
/// documented API; this fact belongs in the probe diagnostics instead of
/// being rediscovered from opaque Win32 error codes.
pub fn caller_spawn_privilege_facts() -> String {
    use windows_sys::Win32::Security::{
        LookupPrivilegeValueW, SE_ASSIGNPRIMARYTOKEN_NAME, SE_IMPERSONATE_NAME,
        SE_INCREASE_QUOTA_NAME,
    };

    let names: [(&str, windows_sys::core::PCWSTR); 3] = [
        ("SeIncreaseQuota", SE_INCREASE_QUOTA_NAME),
        ("SeImpersonate", SE_IMPERSONATE_NAME),
        ("SeAssignPrimaryToken", SE_ASSIGNPRIMARYTOKEN_NAME),
    ];
    // SAFETY: standard token query protocol; handle closed on all paths.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return format!("privilege facts unavailable: {}", last_error());
        }
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenPrivileges, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        let rc = GetTokenInformation(
            token,
            TokenPrivileges,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            len,
            &mut len,
        );
        CloseHandle(token);
        if rc == 0 {
            return format!("privilege facts unavailable: {}", last_error());
        }
        let privileges = &*(buf.as_ptr() as *const TOKEN_PRIVILEGES);
        let entries = std::slice::from_raw_parts(
            privileges.Privileges.as_ptr(),
            privileges.PrivilegeCount as usize,
        );

        let mut facts = Vec::new();
        for (label, name) in names {
            let mut luid = std::mem::zeroed();
            if LookupPrivilegeValueW(std::ptr::null(), name, &mut luid) == 0 {
                facts.push(format!("{label}=?"));
                continue;
            }
            let state = match entries
                .iter()
                .find(|p| p.Luid.LowPart == luid.LowPart && p.Luid.HighPart == luid.HighPart)
            {
                None => "missing",
                Some(p) if (p.Attributes & 2) != 0 => "enabled",
                Some(_) => "held-disabled",
            };
            facts.push(format!("{label}={state}"));
        }
        facts.join(", ")
    }
}

/// The restricting-SID list for [`RestrictedToken`] (§11.4): the caller's
/// own user and logon-session SIDs plus Everyone / BUILTIN\Users /
/// RESTRICTED — the canonical set that keeps ordinary user-level access
/// working (own files, system binaries, the window station) while making
/// the token a *true* restricted token (access checks run a second pass
/// against this list).
///
/// Two reasons this list exists:
///
/// * **Defense in depth** — a process running with this token can no
///   longer exercise group-granted rights beyond the listed SIDs, even
///   though its privileges are already stripped.
/// * **CreateProcessAsUser exemption** — the documented exemption from
///   `SeAssignPrimaryTokenPrivilege` applies to "a restricted version of
///   the caller's primary token"; a privileges-only token (no restricting
///   SIDs) is not reliably treated as restricted by that check, which
///   surfaces as `ERROR_PRIVILEGE_NOT_HELD` (1314) on hosts whose tokens
///   lack the admin privileges (observed on CI runners).
struct RestrictingSids {
    /// Backing buffers for SIDs borrowed from token queries (the SID
    /// pointers point into these).
    _query_bufs: Vec<Vec<u8>>,
    /// SIDs owned via `AllocateAndInitializeSid` (freed in Drop).
    allocated: Vec<windows_sys::Win32::Security::PSID>,
    attrs: Vec<SID_AND_ATTRIBUTES>,
}

impl RestrictingSids {
    /// Build the list from an open token handle (user + logon-session
    /// SIDs) plus the well-known SIDs.
    ///
    /// # Safety
    /// `token` must be a valid handle with `TOKEN_QUERY` access.
    unsafe fn from_token(token: HANDLE) -> Result<Self, SandboxError> {
        let mut out = Self {
            _query_bufs: Vec::new(),
            allocated: Vec::new(),
            attrs: Vec::new(),
        };

        // SAFETY: `token` validity is the caller's contract; every query
        // uses the documented two-call protocol and every returned pointer
        // is read while its backing buffer is alive.
        unsafe {
            // User SID and logon-session SID, queried from the token. Each
            // returned structure embeds a SID pointer into the query buffer;
            // the buffers are kept alive in `_query_bufs` (moving the Vec
            // does not move its heap contents).
            for class in [TokenUser, TokenLogonSid] {
                let mut len = 0u32;
                let _ = GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len);
                if len == 0 {
                    return Err(SandboxError::Isolation(format!(
                        "GetTokenInformation({class}) size query failed: {}",
                        last_error()
                    )));
                }
                let mut buf = vec![0u8; len as usize];
                let rc = GetTokenInformation(token, class, buf.as_mut_ptr() as _, len, &mut len);
                if rc == 0 {
                    return Err(SandboxError::Isolation(format!(
                        "GetTokenInformation({class}) failed: {}",
                        last_error()
                    )));
                }
                let sid = if class == TokenUser {
                    (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid
                } else {
                    let groups = &*(buf.as_ptr() as *const TOKEN_GROUPS);
                    (*groups.Groups.as_ptr()).Sid
                };
                out._query_bufs.push(buf);
                out.attrs.push(SID_AND_ATTRIBUTES {
                    Sid: sid,
                    Attributes: 0,
                });
            }

            // Well-known SIDs: Everyone, BUILTIN\Users, RESTRICTED.
            for (authority, count, r0, r1) in [
                (SECURITY_WORLD_SID_AUTHORITY, 1, SECURITY_WORLD_RID, 0),
                (
                    SECURITY_NT_AUTHORITY,
                    2,
                    SECURITY_BUILTIN_DOMAIN_RID,
                    DOMAIN_ALIAS_RID_USERS,
                ),
                (SECURITY_NT_AUTHORITY, 1, SECURITY_RESTRICTED_CODE_RID, 0),
            ] {
                let mut sid: windows_sys::Win32::Security::PSID = std::ptr::null_mut();
                let rc =
                    AllocateAndInitializeSid(&authority, count, r0, r1, 0, 0, 0, 0, 0, 0, &mut sid);
                if rc == 0 {
                    return Err(SandboxError::Isolation(format!(
                        "AllocateAndInitializeSid failed: {}",
                        last_error()
                    )));
                }
                out.allocated.push(sid);
                out.attrs.push(SID_AND_ATTRIBUTES {
                    Sid: sid,
                    Attributes: 0,
                });
            }
        }
        Ok(out)
    }
}

impl Drop for RestrictingSids {
    fn drop(&mut self) {
        for &sid in &self.allocated {
            // SAFETY: each SID was returned by AllocateAndInitializeSid and
            // is freed exactly once here.
            unsafe { FreeSid(sid) };
        }
    }
}

impl Drop for RestrictedToken {
    fn drop(&mut self) {
        // SAFETY: the handle is owned exclusively by this struct.
        unsafe { CloseHandle(self.handle) };
    }
}

/// Last Win32 error code (thread-local).
pub fn last_error() -> u32 {
    // SAFETY: GetLastError is thread-local and always safe.
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// Best-effort enable of `privileges` on the current process token.
/// Privileges the token does not hold are silently skipped (the caller
/// must not depend on the outcome — verification happens at spawn time).
fn enable_privileges_best_effort(privileges: &[windows_sys::core::PCWSTR]) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: documented AdjustTokenPrivileges protocol; the token handle
    // is closed on all paths and every failure is deliberately ignored.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return;
        }
        for &name in privileges {
            let mut luid = std::mem::zeroed();
            if LookupPrivilegeValueW(std::ptr::null(), name, &mut luid) == 0 {
                continue;
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            // ERROR_NOT_ALL_ASSIGNED (privilege not held) is fine — the
            // restricted-token exemption may make it unnecessary.
            let _ =
                AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
        }
        CloseHandle(token);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn restricted_token_disables_all_privileges() {
        if !cfg!(windows) {
            return;
        }
        let token = RestrictedToken::from_current_process().expect("token machinery");
        // Win32 contract (CreateRestrictedToken + DISABLE_MAX_PRIVILEGE):
        // every privilege is deleted except SeChangeNotifyPrivilege, so at
        // most one privilege stays enabled.
        let enabled = token.enabled_privileges().expect("privilege query");
        assert!(
            enabled <= 1,
            "DISABLE_MAX_PRIVILEGE must leave at most \
             SeChangeNotifyPrivilege, got {enabled}"
        );
    }

    #[test]
    fn elevation_query_works() {
        if !cfg!(windows) {
            return;
        }
        let _ = RestrictedToken::caller_is_elevated().expect("elevation query");
    }
}
