//! Windows capability probe (§9.3, §11).
//!
//! The probe verifies each mechanism functionally instead of assuming:
//!
//! * **Job Objects** — create a probe job, verify limit setting, the
//!   limit-event completion port (`JobObjectNotificationLimitInformation` +
//!   `JOBOBJECT_ASSOCIATE_COMPLETION_PORT`) and accounting queries all
//!   succeed (always available on Windows 8+),
//! * **Restricted token** — derive a restricted token from the caller's
//!   token, verify no privileges remain enabled, and spawn a trivial child
//!   with it through the real `CreateProcessAsUserW` path (§11.4),
//! * **AppContainer** — detection facts plus functional security
//!   verification of **both** isolation domains (§11.5, see
//!   [`crate::appcontainer`]): filesystem isolation is claimed only when a
//!   granted-scope write succeeds and an out-of-scope write is denied;
//!   network isolation only when a connect from inside the container is
//!   denied. Each domain is claimed independently, and only for what the
//!   verification actually proved (§2.6).
//!
//! Everything Windows does not provide for this MVP (namespaces, rlimits,
//! cgroups) is reported as `Unsupported` — never claimed, never silently
//! degraded (§2.4, §2.6).

#[cfg(windows)]
use nsk_core::capability::ToolInfo;
use nsk_core::capability::{
    CapabilityStatus, IsolationCapabilities, Platform, PlatformCapabilities, ResourceCapabilities,
    SecurityCapabilities,
};
use nsk_core::diagnostic::{Diagnostic, codes};
use nsk_core::error::SandboxError;

#[cfg(windows)]
use crate::limits::JobLimits;

/// Full capability probe. On Windows hosts every mechanism is verified
/// functionally; on non-Windows hosts the report stays honest (everything
/// unsupported) and `prepare` refuses before anything can run.
pub async fn probe_capabilities() -> PlatformCapabilities {
    #[cfg(windows)]
    {
        probe_capabilities_windows().await
    }
    #[cfg(not(windows))]
    {
        probe_capabilities_off_host()
    }
}

/// Full capability probe (runs on Windows hosts).
#[cfg(windows)]
async fn probe_capabilities_windows() -> PlatformCapabilities {
    let mut diagnostics = Vec::new();

    // Job Objects: functional verification — creation applies the limits,
    // associates the completion port and registers the notification
    // threshold, so a successful create + accounting query also proves the
    // event path that turns limit crossings into deterministic verdicts
    // (§7.4) exists on this host.
    let job_objects = match crate::job::JobObject::create(JobLimits {
        memory_bytes: Some(64 * 1024 * 1024),
        max_processes: Some(8),
        cpu_rate: None,
        ui_restrictions: false,
    }) {
        Ok(job) => {
            let verified = job.observe_usage().is_ok();
            job.close();
            if verified {
                diagnostics.push(Diagnostic::info(
                    codes::CAPABILITY_VERIFIED,
                    "Job Objects verified functional (create, limits, accounting, limit-event \
                     completion port)",
                ));
                CapabilityStatus::Available
            } else {
                diagnostics.push(Diagnostic::error(
                    codes::CAPABILITY_UNVERIFIED,
                    "Job Object accounting query failed after creation",
                ));
                CapabilityStatus::Failed
            }
        }
        Err(e) => {
            diagnostics.push(Diagnostic::error(
                codes::CAPABILITY_UNAVAILABLE,
                format!("Job Object creation failed: {e}"),
            ));
            CapabilityStatus::Failed
        }
    };

    // Restricted token (§11.4): functional verification — derive the token,
    // confirm DISABLE_MAX_PRIVILEGE left at most SeChangeNotifyPrivilege
    // enabled, then spawn a trivial child *with the token* through the real
    // CreateProcessAsUserW + pipes path and require exit code 0. Only a
    // passing end-to-end check reports `Available` (§2.6).
    let privilege_dropping = match crate::token::RestrictedToken::from_current_process() {
        Ok(token) => match token.enabled_privileges() {
            // Win32 (CreateRestrictedToken + DISABLE_MAX_PRIVILEGE) deletes
            // every privilege except SeChangeNotifyPrivilege, so 0..1
            // enabled privileges is the verified, expected outcome.
            Ok(n) if n <= 1 => match crate::spawn::verify_restricted_spawn(&token).await {
                Ok(()) => {
                    diagnostics.push(Diagnostic::info(
                        codes::CAPABILITY_VERIFIED,
                        "restricted-token spawn verified (CreateProcessAsUserW + \
                             self-managed pipes; DISABLE_MAX_PRIVILEGE token, child exit 0)",
                    ));
                    CapabilityStatus::Available
                }
                Err(e) => {
                    diagnostics.push(Diagnostic::error(
                        codes::CAPABILITY_UNVERIFIED,
                        format!(
                            "restricted-token machinery works but spawning with the \
                                 token failed functional verification: {e} \
                                 [caller privileges: {}]",
                            crate::token::caller_spawn_privilege_facts()
                        ),
                    ));
                    CapabilityStatus::Failed
                }
            },
            Ok(n) => {
                diagnostics.push(Diagnostic::error(
                    codes::CAPABILITY_UNVERIFIED,
                    format!("restricted token kept {n} privileges enabled; unexpected"),
                ));
                CapabilityStatus::Failed
            }
            Err(e) => {
                diagnostics.push(Diagnostic::error(
                    codes::CAPABILITY_UNVERIFIED,
                    format!("restricted-token privilege query failed: {e}"),
                ));
                CapabilityStatus::Failed
            }
        },
        Err(e) => {
            diagnostics.push(Diagnostic::warning(
                codes::CAPABILITY_UNAVAILABLE,
                format!("restricted-token creation unavailable: {e}"),
            ));
            CapabilityStatus::Unsupported
        }
    };

    // AppContainer (§11.5): detection facts plus *functional security
    // verification* of both isolation domains — create a throwaway profile,
    // spawn suspended container children, require the child token to be an
    // AppContainer token, an out-of-scope file write to be denied (with a
    // granted-scope positive control) and a loopback connect to be refused.
    // Each domain is claimed only when its own verification passed: §11.5
    // forbids claiming an unverified boundary and §2.4 forbids claiming an
    // unwired one (the execution path below honors exactly these fields).
    match crate::appcontainer::detect() {
        Ok(facts) => {
            diagnostics.push(Diagnostic::info(
                codes::CAPABILITY_UNVERIFIED,
                format!(
                    "AppContainer detection: in_appcontainer={}, caller_elevated={}",
                    facts.in_appcontainer, facts.caller_elevated
                ),
            ));
        }
        Err(e) => {
            diagnostics.push(Diagnostic::warning(
                codes::CAPABILITY_UNVERIFIED,
                format!("AppContainer detection failed: {e}"),
            ));
        }
    }
    let boundary = crate::appcontainer::verify_appcontainer_boundary().await;
    let filesystem_isolation = if boundary.filesystem_verified() {
        diagnostics.push(Diagnostic::info(
            codes::CAPABILITY_VERIFIED,
            "AppContainer filesystem boundary verified (§11.5): profile creation + container \
             spawn verified; child token confirmed AppContainer, granted-scope write allowed \
             and out-of-scope write denied",
        ));
        CapabilityStatus::Available
    } else {
        diagnostics.push(Diagnostic::warning(
            codes::CAPABILITY_UNVERIFIED,
            format!(
                "AppContainer filesystem boundary verification failed: {}; filesystem \
                 isolation stays Unsupported (fail-closed, §2.4)",
                boundary.filesystem.as_deref().unwrap_or("unknown reason")
            ),
        ));
        CapabilityStatus::Unsupported
    };
    let network_isolation = if boundary.network_verified() {
        diagnostics.push(Diagnostic::info(
            codes::CAPABILITY_VERIFIED,
            "AppContainer network boundary verified (§11.5): loopback connect from inside the \
             container denied (curl refused or timed out on a dropped SYN, listener saw no \
             connection)",
        ));
        CapabilityStatus::Available
    } else {
        diagnostics.push(Diagnostic::warning(
            codes::CAPABILITY_UNVERIFIED,
            format!(
                "AppContainer network boundary verification failed: {}; network isolation \
                 stays Unsupported (fail-closed, §2.4)",
                boundary.network.as_deref().unwrap_or("unknown reason")
            ),
        ));
        CapabilityStatus::Unsupported
    };

    PlatformCapabilities {
        platform: Platform::Windows,
        isolation: IsolationCapabilities {
            user_namespace: CapabilityStatus::Unsupported,
            mount_namespace: CapabilityStatus::Unsupported,
            pid_namespace: CapabilityStatus::Unsupported,
            network_namespace: CapabilityStatus::Unsupported,
            ipc_namespace: CapabilityStatus::Unsupported,
            uts_namespace: CapabilityStatus::Unsupported,
            // Filesystem/network isolation come from the AppContainer
            // boundary (per-path ACL grants, zero network capabilities), not
            // from Job Objects (§11.3/§11.5).
            filesystem_isolation,
            network_isolation,
            launcher: ToolInfo {
                name: "native (Job Objects + AppContainer)".into(),
                status: job_objects,
                ..Default::default()
            },
        },
        resources: ResourceCapabilities {
            cgroup_v2: CapabilityStatus::Unsupported,
            controllers: nsk_core::capability::CgroupControllers::unsupported(),
            // No POSIX rlimits on Windows.
            rlimits: CapabilityStatus::Unsupported,
            rlimit_address_space: CapabilityStatus::Unsupported,
            rlimit_processes: CapabilityStatus::Unsupported,
            job_objects,
            memory_watchdog: CapabilityStatus::Unsupported,
            process_watchdog: CapabilityStatus::Unsupported,
            process_tree_kill: job_objects,
            disk_quota: CapabilityStatus::Unsupported,
            // Runtime-level workspace scan + kill; independent of the
            // Windows mechanisms above.
            disk_watchdog: CapabilityStatus::Available,
        },
        security: SecurityCapabilities {
            seccomp: CapabilityStatus::Unsupported,
            // No setuid mechanism exists on Windows; NNP is not applicable.
            no_new_privileges: CapabilityStatus::Unsupported,
            privilege_dropping,
        },
        diagnostics,
    }
}

/// Non-Windows hosts must never pretend to provide Windows mechanisms.
pub fn probe_capabilities_off_host() -> PlatformCapabilities {
    PlatformCapabilities {
        platform: Platform::Windows,
        isolation: IsolationCapabilities::unsupported(),
        resources: ResourceCapabilities {
            cgroup_v2: CapabilityStatus::Unsupported,
            controllers: nsk_core::capability::CgroupControllers::unsupported(),
            rlimits: CapabilityStatus::Unsupported,
            rlimit_address_space: CapabilityStatus::Unsupported,
            rlimit_processes: CapabilityStatus::Unsupported,
            job_objects: CapabilityStatus::Unsupported,
            memory_watchdog: CapabilityStatus::Unsupported,
            process_watchdog: CapabilityStatus::Unsupported,
            process_tree_kill: CapabilityStatus::Unsupported,
            disk_quota: CapabilityStatus::Unsupported,
            disk_watchdog: CapabilityStatus::Unsupported,
        },
        security: SecurityCapabilities::unsupported(),
        diagnostics: vec![Diagnostic::warning(
            codes::CAPABILITY_UNAVAILABLE,
            "Windows provider probed on a non-Windows host: no mechanism can be verified \
             or provided here",
        )],
    }
}

/// Validate the probe ran on the right host, used by `probe()`.
pub fn ensure_windows_host() -> Result<(), SandboxError> {
    if std::env::consts::OS == "windows" {
        Ok(())
    } else {
        Err(SandboxError::Provider {
            provider: "windows".into(),
            message: "the Windows provider only runs on Windows hosts".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[tokio::test]
    async fn off_host_probe_is_honest() {
        if cfg!(windows) {
            return;
        }
        let caps = probe_capabilities_off_host();
        assert_eq!(caps.platform, Platform::Windows);
        assert_eq!(caps.resources.job_objects, CapabilityStatus::Unsupported);
        assert!(!caps.diagnostics.is_empty());
        assert!(caps.diagnostics[0].message.contains("non-Windows host"));
    }

    #[tokio::test]
    async fn on_host_probe_verifies_job_objects_and_isolation() {
        if !cfg!(windows) {
            return;
        }
        let caps = probe_capabilities().await;
        assert_eq!(caps.platform, Platform::Windows);
        assert_eq!(caps.resources.job_objects, CapabilityStatus::Available);
        assert_eq!(
            caps.resources.process_tree_kill,
            CapabilityStatus::Available
        );
        // §11.5: fs/network isolation are claimed only for the domains whose
        // real security verification passed. Both must pass on a healthy
        // Windows host — a failure here means the boundary is not enforced.
        assert_eq!(
            caps.isolation.filesystem_isolation,
            CapabilityStatus::Available,
            "diagnostics: {:#?}",
            caps.diagnostics
        );
        assert_eq!(
            caps.isolation.network_isolation,
            CapabilityStatus::Available,
            "diagnostics: {:#?}",
            caps.diagnostics
        );
        assert!(
            caps.diagnostics
                .iter()
                .any(|d| d.code == codes::CAPABILITY_VERIFIED)
        );
    }
}
