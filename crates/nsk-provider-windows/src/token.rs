//! Restricted Token machinery (§11.4) — Windows implementation.
//!
//! This module owns the token side of reduced-privilege process creation:
//! duplicating the caller's primary token and deriving a restricted token
//! with `DISABLE_MAX_PRIVILEGE` (every privilege removed except
//! `SeChangeNotifyPrivilege`, per the Win32 contract).
//!
//! Process creation *with* the token lives in [`crate::spawn`]
//! (`CreateProcessAsUserW` + self-managed pipes + handle-inheritance
//! allowlist); the probe verifies the combined path functionally before
//! `privilege_dropping` is reported `Available` (§2.6).

use nsk_core::error::SandboxError;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, DuplicateTokenEx, GetTokenInformation,
    SecurityAnonymous, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_PRIVILEGES,
    TOKEN_QUERY, TokenPrimary, TokenPrivileges,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

// TokenElevation information class (i32 per the GetTokenInformation ABI).
const TOKEN_INFO_ELEVATION: i32 = 20;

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
                0,
                std::ptr::null(),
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
