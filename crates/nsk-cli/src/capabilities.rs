//! Capability reporting helpers shared by `doctor` / `capabilities`.

use nsk_core::capability::{CapabilityStatus, PlatformCapabilities};

/// Render a capability status as a stable short token.
pub fn status_token(s: CapabilityStatus) -> &'static str {
    match s {
        CapabilityStatus::Available => "available",
        CapabilityStatus::Unsupported => "unsupported",
        CapabilityStatus::PermissionDenied => "permission-denied",
        CapabilityStatus::NotConfigured => "not-configured",
        CapabilityStatus::Failed => "failed",
        CapabilityStatus::Unknown => "unknown",
    }
}

/// A flat capability table row (for JSON output).
#[derive(Debug, serde::Serialize)]
pub struct CapabilityRow {
    pub name: String,
    pub status: String,
    pub detail: Option<String>,
}

/// Flatten a capability report into rows.
pub fn flatten(caps: &PlatformCapabilities) -> Vec<CapabilityRow> {
    let mut rows = Vec::new();
    let iso = &caps.isolation;
    for (name, status) in [
        ("isolation.user_namespace", iso.user_namespace),
        ("isolation.mount_namespace", iso.mount_namespace),
        ("isolation.pid_namespace", iso.pid_namespace),
        ("isolation.network_namespace", iso.network_namespace),
        ("isolation.ipc_namespace", iso.ipc_namespace),
        ("isolation.uts_namespace", iso.uts_namespace),
        ("isolation.filesystem_isolation", iso.filesystem_isolation),
        ("isolation.network_isolation", iso.network_isolation),
    ] {
        rows.push(CapabilityRow {
            name: name.into(),
            status: status_token(status).into(),
            detail: None,
        });
    }
    rows.push(CapabilityRow {
        name: format!("isolation.launcher.{}", iso.launcher.name),
        status: status_token(iso.launcher.status).into(),
        detail: iso.launcher.version.clone(),
    });

    let res = &caps.resources;
    for (name, status) in [
        ("resources.cgroup_v2", res.cgroup_v2),
        ("resources.controllers.cpu", res.controllers.cpu),
        ("resources.controllers.memory", res.controllers.memory),
        ("resources.controllers.pids", res.controllers.pids),
        ("resources.rlimits", res.rlimits),
        ("resources.rlimit_address_space", res.rlimit_address_space),
        ("resources.rlimit_processes", res.rlimit_processes),
        ("resources.job_objects", res.job_objects),
        ("resources.memory_watchdog", res.memory_watchdog),
        ("resources.process_watchdog", res.process_watchdog),
        ("resources.process_tree_kill", res.process_tree_kill),
        ("resources.disk_quota", res.disk_quota),
        ("resources.disk_watchdog", res.disk_watchdog),
    ] {
        rows.push(CapabilityRow {
            name: name.into(),
            status: status_token(status).into(),
            detail: None,
        });
    }

    let sec = &caps.security;
    for (name, status) in [
        ("security.seccomp", sec.seccomp),
        ("security.no_new_privileges", sec.no_new_privileges),
        ("security.privilege_dropping", sec.privilege_dropping),
    ] {
        rows.push(CapabilityRow {
            name: name.into(),
            status: status_token(status).into(),
            detail: None,
        });
    }
    rows
}

/// Does this report allow *any* isolated execution? (Domain-level check:
/// filesystem or network isolation by any mechanism.)
pub fn isolation_usable(caps: &PlatformCapabilities) -> bool {
    caps.isolation.filesystem_isolation.is_available()
        || caps.isolation.network_isolation.is_available()
}
