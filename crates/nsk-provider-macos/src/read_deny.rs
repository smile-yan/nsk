//! Targeted read denial for host credential stores (macOS).
//!
//! The Seatbelt profile allows `file-read*` globally, because the dynamic
//! loader, frameworks and every toolchain a sandboxed workload may use live
//! outside the workspace. The consequence is that a sandboxed process runs
//! with **the caller's full read access to the host** — including
//! `~/.ssh/id_*`, `~/.aws/credentials` and the login keychain databases.
//!
//! A full read allow-list would close that (see
//! `docs/macos-read-path-evaluation.md`), but it needs a maintained list of
//! every system and toolchain path, which is exactly the maintenance burden
//! the evaluation rejects. This module implements the part that costs almost
//! nothing and removes the highest-value reads: a **fixed, small deny-list of
//! well-known credential stores**, emitted as `(deny file-read* (subpath …))`
//! *after* the global read allow.
//!
//! Ordering matters: SBPL resolves rules last-match-wins, which is the same
//! mechanism Apple's own `application.sb` relies on (it allows
//! `(subpath "/Library")` and then denies narrower paths inside it, and
//! re-allows `/Library/Preferences/Logging` immediately after).
//!
//! What this is *not*: `filesystem.deny_host_paths`. That field means "no
//! unlisted host path is reachable" and stays refused on macOS — this
//! module narrows specific subtrees, it does not hide the host.

use std::path::{Path, PathBuf};

/// Credential stores denied by default, relative to the invoking user's
/// home directory.
///
/// Deliberately short and unambiguous: each entry is a directory (or file)
/// that exists only to hold secrets, so a workload that reads it is either
/// exfiltrating credentials or was given the wrong workspace. Anything a
/// normal build needs (`~/.gitconfig`, `~/.cargo`, `~/.rustup`, …) is *not*
/// listed.
pub const DEFAULT_DENY_ENTRIES: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".netrc",
    ".npmrc",
    ".git-credentials",
    ".config/gh",
    "Library/Keychains",
];

/// The resolved deny-list for one sandbox, plus why entries were dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadDeny {
    /// Canonical paths to deny reads of.
    pub paths: Vec<PathBuf>,
    /// Human-readable notes for the result diagnostics.
    pub notes: Vec<String>,
}

impl ReadDeny {
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

/// Home directory of the invoking user.
///
/// `HOME` is what the CLI process was started with, which is the identity
/// whose credentials are at stake. (The child gets `HOME=<workspace>`, so its
/// own view is already narrowed.)
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
}

/// Build the deny-list for one sandbox.
///
/// * `enabled` — the provider's `deny_host_credentials` switch;
/// * `home` — invoking user's home (`None` disables the built-in list);
/// * `extra` — caller-supplied additional subtrees;
/// * `workspace` / `writable` — never denied: a deny that covers something
///   the sandbox must read (its own workspace) would break every run, so
///   those entries are dropped and reported instead. Both must already be
///   canonical (the provider canonicalizes them before calling).
pub fn resolve(
    enabled: bool,
    home: Option<&Path>,
    extra: &[PathBuf],
    workspace: &Path,
    writable: &[PathBuf],
) -> ReadDeny {
    if !enabled {
        return ReadDeny {
            paths: Vec::new(),
            notes: vec![
                "host credential read denial disabled by configuration; sandboxed processes can \
                 read the caller's credential stores (~/.ssh, ~/Library/Keychains, …)"
                    .to_string(),
            ],
        };
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(home) = home {
        for rel in DEFAULT_DENY_ENTRIES {
            candidates.push(home.join(rel));
        }
    }
    candidates.extend(extra.iter().cloned());

    let mut read_deny = ReadDeny::default();
    for candidate in candidates {
        let Ok(canonical) = candidate.canonicalize() else {
            // Not present on this host: nothing to protect. Silence is
            // correct here — listing absent paths in diagnostics every run
            // would train operators to ignore them.
            continue;
        };
        // Only "the sandbox lives inside the denied subtree" disqualifies an
        // entry; a deny *inside* the workspace is a caller's deliberate
        // narrowing and is kept.
        if workspace.starts_with(&canonical) {
            read_deny.notes.push(format!(
                "read denial skipped for {}: it contains the sandbox workspace",
                canonical.display()
            ));
            continue;
        }
        if let Some(overlapping) = writable.iter().find(|w| w.starts_with(&canonical)) {
            read_deny.notes.push(format!(
                "read denial skipped for {}: it contains the writable path {}",
                canonical.display(),
                overlapping.display()
            ));
            continue;
        }
        if !read_deny.paths.contains(&canonical) {
            read_deny.paths.push(canonical);
        }
    }
    read_deny
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    #[test]
    fn existing_credential_stores_are_denied() {
        let home = tmp();
        std::fs::create_dir_all(home.path().join(".ssh")).unwrap();
        std::fs::write(home.path().join(".ssh/id_ed25519"), b"key").unwrap();
        std::fs::create_dir_all(home.path().join("Library/Keychains")).unwrap();
        std::fs::write(home.path().join(".netrc"), b"machine x").unwrap();
        // Absent entries are skipped without noise.
        let ws = tmp().path().canonicalize().unwrap();

        let deny = resolve(true, Some(home.path()), &[], &ws, &[]);
        let paths: Vec<String> = deny.paths.iter().map(|p| p.display().to_string()).collect();
        assert!(
            paths.iter().any(|p| p.ends_with("/.ssh")),
            "~/.ssh must be denied: {paths:?}"
        );
        assert!(paths.iter().any(|p| p.ends_with("/.netrc")));
        assert!(paths.iter().any(|p| p.ends_with("/Library/Keychains")));
        assert!(
            !paths.iter().any(|p| p.ends_with("/.aws")),
            "absent entries must not appear"
        );
        // Canonical form (macOS: /var → /private/var).
        for p in &deny.paths {
            assert!(Path::new(p).is_absolute());
            assert!(
                !Path::new(p).display().to_string().starts_with("/var/"),
                "paths must be canonical: {p:?}"
            );
        }
    }

    #[test]
    fn workspace_overlap_drops_the_entry_and_says_so() {
        let home = tmp();
        std::fs::create_dir_all(home.path().join(".ssh")).unwrap();
        // Workspace *inside* the denied subtree.
        let ws = home.path().join(".ssh/work");
        std::fs::create_dir_all(&ws).unwrap();

        let ws = ws.canonicalize().unwrap();
        let deny = resolve(true, Some(home.path()), &[], &ws, &[]);
        assert!(
            deny.paths.is_empty(),
            "a deny covering the workspace must be dropped: {:?}",
            deny.paths
        );
        assert!(
            deny.notes
                .iter()
                .any(|n| n.contains("contains the sandbox workspace")),
            "the drop must be reported: {:?}",
            deny.notes
        );
    }

    #[test]
    fn writable_path_overlap_drops_the_entry() {
        let home = tmp();
        std::fs::create_dir_all(home.path().join(".docker")).unwrap();
        let ws = tmp();
        let ws = ws.path().canonicalize().unwrap();
        let writable = [home.path().join(".docker/creds")];
        std::fs::create_dir_all(&writable[0]).unwrap();
        let writable = [writable[0].canonicalize().unwrap()];

        let deny = resolve(true, Some(home.path()), &[], &ws, &writable);
        assert!(deny.paths.is_empty(), "{:?}", deny.paths);
        assert!(
            deny.notes
                .iter()
                .any(|n| n.contains("contains the writable path"))
        );
    }

    #[test]
    fn extra_paths_are_honoured_and_deduplicated() {
        let ws = tmp();
        let extra_dir = tmp();
        std::fs::write(extra_dir.path().join("secret"), b"s").unwrap();

        let deny = resolve(
            true,
            None,
            &[
                extra_dir.path().to_path_buf(),
                extra_dir.path().to_path_buf(),
            ],
            ws.path(),
            &[],
        );
        assert_eq!(deny.paths.len(), 1, "{:?}", deny.paths);
        assert!(
            deny.paths[0].ends_with("secret")
                || deny.paths[0] == extra_dir.path().canonicalize().unwrap()
        );
    }

    #[test]
    fn disabling_reports_what_stays_readable() {
        let deny = resolve(false, None, &[], Path::new("/ws"), &[]);
        assert!(deny.is_empty());
        assert!(
            deny.notes[0].contains("disabled by configuration"),
            "{:?}",
            deny.notes
        );
    }
}
