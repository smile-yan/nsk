//! `inspect` subcommand.
//!
//! Two sources are supported:
//!
//! * a stored result document (`run --json > result.json`) — the phase-1
//!   behaviour, unchanged;
//! * a live registry record (`--id <sandbox-id>`), which works while the run
//!   is still executing in *another* process.

use std::path::PathBuf;

use nsk_core::result::SandboxResult;
use nsk_runtime::run_registry::{RunRegistry, now_ms};

/// Load a result from a JSON file.
pub fn load_result(path: &PathBuf) -> Result<SandboxResult, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str(&text)
        .map_err(|e| format!("invalid result JSON in {}: {e}", path.display()))
}

/// Render the inspect report.
pub fn inspect(path: &PathBuf) -> Result<i32, String> {
    let result = load_result(path)?;
    crate::report::print_result_summary(&result);
    Ok(crate::run::exit_code_for(result.status))
}

/// Render a sandbox from the run registry (live or finished).
pub fn inspect_record(registry: &RunRegistry, target: &str, json: bool) -> Result<i32, String> {
    let id = crate::control::resolve_id(registry, target)?;
    let record = registry
        .load(&id)
        .map_err(|e| format!("cannot read run record {id}: {e}"))?
        .ok_or_else(|| {
            format!(
                "sandbox {id} is not tracked in {}",
                registry.dir().display()
            )
        })?;
    let liveness = record.liveness(now_ms());
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&record).unwrap_or_default()
        );
    } else {
        crate::control::print_record(&record, liveness);
    }
    Ok(match record.status {
        Some(status) => crate::run::exit_code_for(status),
        // Still running: "not decided yet" rather than a failure code.
        None => 0,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn roundtrip_result_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("result.json");
        let mut r = nsk_core::result::SandboxResult::new(
            nsk_core::id::SandboxId::new(),
            nsk_core::result::SandboxStatus::Success,
        );
        r.output.stdout.total_bytes = 3;
        std::fs::write(&path, serde_json::to_string(&r).unwrap()).unwrap();
        let loaded = load_result(&path).unwrap();
        assert_eq!(loaded.status, nsk_core::result::SandboxStatus::Success);
        assert_eq!(loaded.output.stdout.total_bytes, 3);
    }

    #[test]
    fn invalid_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        std::fs::write(&path, "not json").unwrap();
        assert!(load_result(&path).is_err());
    }
}
