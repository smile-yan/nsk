//! Cross-process control helpers for the CLI: run listing, id resolution and
//! cancel.
//!
//! Every command here talks to the [`RunRegistry`] only — the owner of a
//! sandbox is the process that started it, so nothing in this module touches
//! another process' children directly.

use std::time::Duration;

use nsk_core::id::SandboxId;
use nsk_core::result::SandboxStatus;
use nsk_runtime::run_registry::{RegistryError, RunLiveness, RunRecord, RunRegistry};

/// Default wait after a cancel request: long enough for a supervisor
/// escalation (SIGTERM → grace → SIGKILL) plus cleanup on a loaded host.
pub const CANCEL_TIMEOUT: Duration = Duration::from_secs(30);

/// Resolve a user-supplied id: a full UUID, or an unambiguous prefix (the
/// short form printed by `nsk ps`).
pub fn resolve_id(registry: &RunRegistry, input: &str) -> Result<SandboxId, String> {
    let trimmed = input.trim();
    if let Ok(id) = trimmed.parse::<SandboxId>() {
        return Ok(id);
    }
    if trimmed.is_empty() || trimmed.len() > 36 {
        return Err(format!("'{input}' is not a sandbox id or id prefix"));
    }
    let matches: Vec<SandboxId> = registry
        .list()
        .map_err(|e| format!("cannot read run registry: {e}"))?
        .into_iter()
        .filter(|v| v.record.id.to_string().starts_with(trimmed))
        .map(|v| v.record.id)
        .collect();
    match matches.len() {
        0 => Err(format!("no tracked sandbox matches id prefix '{trimmed}'")),
        1 => Ok(matches[0]),
        _ => Err(format!(
            "id prefix '{trimmed}' is ambiguous ({} matches); use a longer prefix",
            matches.len()
        )),
    }
}

/// Render `nsk ps`. Returns the number of rows printed.
pub fn print_list(registry: &RunRegistry, all: bool) -> Result<usize, String> {
    let mut views = registry
        .list()
        .map_err(|e| format!("cannot read run registry {}: {e}", registry.dir().display()))?;
    if !all {
        // Default: what a user can still act on.
        views.retain(|v| v.liveness != RunLiveness::Finished);
    }
    if views.is_empty() {
        println!(
            "no {}sandboxes in {}",
            if all { "" } else { "live " },
            registry.dir().display()
        );
        return Ok(0);
    }
    println!(
        "{:<10} {:<12} {:<10} {:>7} {:>7}  COMMAND",
        "ID", "STATE", "LIVENESS", "PID", "AGE"
    );
    for view in &views {
        let record = &view.record;
        println!(
            "{:<10} {:<12} {:<10} {:>7} {:>7}  {}",
            record.id.short(),
            state_label(record),
            view.liveness.as_str(),
            if record.pid == 0 {
                "-".to_string()
            } else {
                record.pid.to_string()
            },
            age_label(record),
            record.command,
        );
    }
    Ok(views.len())
}

/// Render one record (shared by `ps --json` consumers and `inspect --id`).
pub fn print_record(record: &RunRecord, liveness: RunLiveness) {
    println!("=== sandbox {} ===", record.id);
    println!("state:        {:?}", record.state);
    println!("liveness:     {}", liveness.as_str());
    println!("provider:     {}", record.provider);
    println!(
        "pid:          {} (owner {})",
        if record.pid == 0 {
            "-".to_string()
        } else {
            record.pid.to_string()
        },
        record.owner_pid
    );
    if let Some(status) = record.status {
        println!("status:       {status:?}");
    }
    if let Some(code) = record.exit_code {
        println!("exit code:    {code}");
    }
    println!("command:      {}", record.command);
    if let Some(ws) = &record.workspace {
        println!("workspace:    {}", ws.display());
    }
    println!("age:          {}", age_label(record));
    if record.cancel_requested {
        println!("cancel:       requested (registry)");
    }
    if let Some(usage) = &record.usage {
        println!("wall time:    {:.3}s", usage.wall_time.as_secs_f64());
        if let Some(cpu) = usage.cpu_time {
            println!("cpu time:     {:.3}s", cpu.as_secs_f64());
        }
        if let Some(peak) = usage.memory_peak_bytes {
            println!("memory peak:  {peak} B");
        }
        if let Some(disk) = usage.disk_usage_bytes {
            println!("workspace:    {disk} B");
        }
        println!(
            "output:       stdout {} B, stderr {} B",
            usage.stdout_bytes, usage.stderr_bytes
        );
    }
    if !record.diagnostics.is_empty() {
        println!("diagnostics:");
        for d in &record.diagnostics {
            println!("  [{:?}] {}: {}", d.severity, d.code, d.message);
        }
    }
}

fn state_label(record: &RunRecord) -> String {
    match record.status {
        Some(status) => format!("{:?}", status),
        None => format!("{:?}", record.state),
    }
}

fn age_label(record: &RunRecord) -> String {
    let now = nsk_runtime::run_registry::now_ms();
    let ms = now.saturating_sub(record.created_at_ms);
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else if ms < 3_600_000 {
        format!("{}m{}s", ms / 60_000, (ms % 60_000) / 1000)
    } else {
        format!("{}h", ms / 3_600_000)
    }
}

/// `nsk cancel <id>`: deposit the request and wait for the terminal record.
///
/// Returns the CLI exit code derived from the final status (same mapping as
/// `run`), so scripts can branch on it.
pub async fn cancel(
    registry: &RunRegistry,
    target: &str,
    timeout: Duration,
    json: bool,
) -> Result<i32, String> {
    let id = resolve_id(registry, target)?;
    match registry.request_cancel(&id) {
        Ok(()) => eprintln!("[nsk] cancel requested for {id}"),
        Err(RegistryError::Finished(_, state)) => {
            let record = registry
                .load(&id)
                .map_err(|e| format!("cannot read record: {e}"))?
                .ok_or_else(|| format!("sandbox {id} vanished from the registry"))?;
            eprintln!("[nsk] sandbox {id} already finished ({state:?})");
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&record).unwrap_or_default()
                );
            }
            return Ok(exit_code(record.status));
        }
        Err(e) => return Err(e.to_string()),
    }

    match registry.wait_terminal(&id, timeout).await {
        Ok(Some(record)) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&record).unwrap_or_default()
                );
            } else {
                print_record(&record, RunLiveness::Finished);
            }
            Ok(exit_code(record.status))
        }
        Ok(None) => Err(format!(
            "cancel requested, but sandbox {id} did not finish within {}s \
             (it will still honour the request; re-run `nsk inspect --id {id}`)",
            timeout.as_secs()
        )),
        Err(RegistryError::Stale(_, age)) => Err(format!(
            "sandbox {id} stopped heartbeating {age} ms ago while cancelling; \
             its owner is gone — run `nsk cleanup` to recover its workspace"
        )),
        Err(e) => Err(e.to_string()),
    }
}

/// Exit code for a final status (mirrors `run`'s classification).
fn exit_code(status: Option<SandboxStatus>) -> i32 {
    match status {
        Some(status) => crate::run::exit_code_for(status),
        None => 4,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use nsk_core::state::SandboxState;

    fn registry() -> (tempfile::TempDir, RunRegistry) {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = RunRegistry::new(dir.path().join("state")).expect("registry");
        (dir, reg)
    }

    #[test]
    fn resolves_full_ids_and_prefixes() {
        let (_tmp, reg) = registry();
        let id = SandboxId::new();
        reg.publish(&RunRecord::new(id, "mock", "x")).unwrap();

        assert_eq!(resolve_id(&reg, &id.to_string()).unwrap(), id);
        assert_eq!(resolve_id(&reg, &id.short()).unwrap(), id);
        // Whitespace from a copy/paste of the `ps` table.
        assert_eq!(resolve_id(&reg, &format!(" {} ", id.short())).unwrap(), id);

        assert!(resolve_id(&reg, "zzzzzzzz").is_err());
        assert!(resolve_id(&reg, "").is_err());
        assert!(resolve_id(&reg, &format!("{} ", "x".repeat(40))).is_err());
    }

    #[test]
    fn ambiguous_prefix_is_refused() {
        let (_tmp, reg) = registry();
        // Craft ids sharing a prefix (random UUIDs never would).
        for full in [
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-000000000002",
        ] {
            let id: SandboxId = full.parse().expect("uuid");
            reg.publish(&RunRecord::new(id, "mock", "x")).unwrap();
        }
        let err = resolve_id(&reg, "0000").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
        assert!(resolve_id(&reg, "00000000-0000").is_err());
        // The full id always resolves.
        let full = "00000000-0000-0000-0000-000000000001";
        assert_eq!(resolve_id(&reg, full).unwrap().to_string(), full);
    }

    #[test]
    fn list_filters_finished_unless_all() {
        let (_tmp, reg) = registry();
        let live = SandboxId::new();
        reg.publish(&RunRecord::new(live, "mock", "sleep 30"))
            .unwrap();
        let done = SandboxId::new();
        let mut record = RunRecord::new(done, "mock", "echo hi");
        record.state = SandboxState::Completed;
        record.status = Some(SandboxStatus::Success);
        reg.publish(&record).unwrap();

        assert_eq!(print_list(&reg, false).unwrap(), 1);
        assert_eq!(print_list(&reg, true).unwrap(), 2);
    }

    #[tokio::test]
    async fn cancel_reports_already_finished_runs() {
        let (_tmp, reg) = registry();
        let id = SandboxId::new();
        let mut record = RunRecord::new(id, "mock", "echo hi");
        record.state = SandboxState::Completed;
        record.status = Some(SandboxStatus::Success);
        reg.publish(&record).unwrap();
        let code = cancel(&reg, &id.short(), CANCEL_TIMEOUT, false)
            .await
            .expect("already finished is not an error");
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn cancel_errors_on_unknown_ids() {
        let (_tmp, reg) = registry();
        let err = cancel(&reg, &SandboxId::new().to_string(), CANCEL_TIMEOUT, false)
            .await
            .unwrap_err();
        assert!(
            err.contains("no tracked sandbox") || err.contains("not tracked"),
            "{err}"
        );
    }
}
