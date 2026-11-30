//! Command-line and environment-block construction for `CreateProcessAsUserW`
//! (§11.4) — pure UTF-16 logic, unit-tested on every host.
//!
//! Windows passes a *single* command-line string; the child re-parses it
//! with MSVCRT/`CommandLineToArgvW` rules. Quoting must therefore follow
//! those rules exactly or arguments with spaces/backslashes/quotes are
//! silently mangled:
//!
//! * an argument is quoted when it is empty or contains space/tab/quote;
//! * backslashes are literal except when they precede a quote or the
//!   closing quote, where they must be doubled;
//! * a literal quote is emitted as `\"` (with preceding backslashes doubled).
//!
//! The environment block is a sequence of `KEY=VALUE\0` UTF-16 strings
//! terminated by an extra `\0`, sorted case-insensitively by key (the
//! Win32 contract for `lpEnvironment`).

/// Minimal environment for sandbox / probe / test children spawned through
/// this crate. Two Win32 contract details force this exact set:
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
/// with documented fallbacks, so the same block is also usable as the base
/// for a sandboxed child — providers override `TEMP`/`TMP` and the
/// caller-supplied variables on top.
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

/// Characters that force an argument into quotes (space, tab).
const WS: [u16; 2] = [0x20, 0x09];
const QUOTE: u16 = 0x22;
const BACKSLASH: u16 = 0x5C;
const NUL: u16 = 0;

/// Quote one argument per MSVCRT rules and append it to `out`.
fn push_quoted(out: &mut Vec<u16>, arg: &[u16]) {
    let needs_quotes = arg.is_empty() || arg.iter().any(|c| WS.contains(c) || *c == QUOTE);
    if !needs_quotes {
        out.extend_from_slice(arg);
        return;
    }
    out.push(QUOTE);
    let mut backslashes = 0usize;
    for &c in arg {
        match c {
            BACKSLASH => backslashes += 1,
            QUOTE => {
                // Double the pending backslashes, escape the quote itself.
                out.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2 + 1));
                out.push(QUOTE);
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n(BACKSLASH, backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    // Backslashes before the closing quote must be doubled.
    out.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
    out.push(QUOTE);
}

/// Build the mutable command-line string for `CreateProcessAsUserW`
/// (without the trailing NUL — the caller appends it to the mutable
/// buffer it passes to Win32).
///
/// # Errors
/// Returns an error when an argument contains an interior NUL (which would
/// silently truncate the command line) or when `args` is empty.
pub fn quote_command_line(args: &[Vec<u16>]) -> Result<Vec<u16>, String> {
    if args.is_empty() {
        return Err("empty argv".into());
    }
    let mut out = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        if arg.contains(&NUL) {
            return Err(format!("argv[{i}] contains an interior NUL"));
        }
        if i > 0 {
            out.push(0x20);
        }
        push_quoted(&mut out, arg);
    }
    Ok(out)
}

/// Build the `lpEnvironment` block: sorted `KEY=VALUE\0` entries plus the
/// terminating `\0` (an empty environment is therefore the single
/// terminator `[0]`).
///
/// Note: `CreateProcess*` rejects a *custom* block that lacks `SystemRoot`
/// with `ERROR_ENVVAR_NOT_FOUND` (203) — callers spawning real children
/// must include it (see `crate::spawn::minimal_child_env`).
///
/// Entries with an empty key or a `=` in the key are skipped (they cannot
/// be represented); interior NULs in keys or values are an error (they
/// would corrupt the block layout).
pub fn build_env_block(vars: &[(String, String)]) -> Result<Vec<u16>, String> {
    let mut entries: Vec<(&String, &String)> = vars
        .iter()
        .filter(|(k, _)| !k.is_empty() && !k.contains('='))
        .map(|(k, v)| (k, v))
        .collect();
    // Win32 contract: case-insensitive (ordinal uppercase) key order.
    entries.sort_by_key(|(k, _)| k.to_uppercase());

    let mut out = Vec::new();
    for (k, v) in entries {
        if k.contains('\0') || v.contains('\0') {
            return Err(format!("environment entry {k:?} contains an interior NUL"));
        }
        out.extend(k.encode_utf16());
        out.push(0x3D); // '='
        out.extend(v.encode_utf16());
        out.push(NUL);
    }
    out.push(NUL);
    Ok(out)
}

/// Encode a Rust string as a NUL-terminated UTF-16 buffer (paths,
/// application names).
pub fn wide_null(s: &str) -> Result<Vec<u16>, String> {
    if s.contains('\0') {
        return Err("string contains an interior NUL".into());
    }
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(NUL);
    Ok(v)
}

/// Path text safe to hand to a **child** process (its cwd or an
/// environment value), with the `\\?\` verbatim prefix stripped.
///
/// `CreateProcess` itself accepts verbatim paths, but the child re-parses
/// them: `cmd.exe` reads `\\?\C:\…` as a UNC path, prints "UNC paths are
/// not supported. Defaulting to Windows directory." and then resolves
/// relative commands under `C:\Windows` — i.e. outside every granted scope
/// (Windows CI, 2026-11-30). Workspace roots are canonicalized with
/// `std::fs::canonicalize`, which yields the verbatim form on Windows, so
/// every child-facing use must be normalized.
///
/// The verbatim form is kept when the plain path would not be usable
/// anyway (beyond the legacy `MAX_PATH` limit): there, dropping the prefix
/// would trade one failure for another.
pub fn child_path(path: &std::path::Path) -> std::path::PathBuf {
    /// Longest plain path that still fits the legacy limit (259 chars +
    /// NUL); conservative on purpose.
    const PLAIN_LIMIT: usize = 259;

    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    let plain = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        return path.to_path_buf();
    };
    if plain.len() <= PLAIN_LIMIT {
        std::path::PathBuf::from(plain)
    } else {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn text(v: &[u16]) -> String {
        String::from_utf16(v).unwrap()
    }

    #[test]
    fn plain_args_pass_verbatim() {
        let args = vec![wide("cmd.exe"), wide("/C"), wide("echo")];
        assert_eq!(text(&quote_command_line(&args).unwrap()), "cmd.exe /C echo");
    }

    #[test]
    fn spaces_force_quotes() {
        let args = vec![wide("C:\\Program Files\\app.exe"), wide("hello world")];
        assert_eq!(
            text(&quote_command_line(&args).unwrap()),
            "\"C:\\Program Files\\app.exe\" \"hello world\""
        );
    }

    #[test]
    fn empty_arg_becomes_empty_quotes() {
        let args = vec![wide("cmd"), wide("")];
        assert_eq!(text(&quote_command_line(&args).unwrap()), "cmd \"\"");
    }

    #[test]
    fn quotes_are_escaped_with_backslash() {
        let args = vec![wide("a\"b")];
        assert_eq!(text(&quote_command_line(&args).unwrap()), "\"a\\\"b\"");
    }

    #[test]
    fn backslashes_before_closing_quote_double() {
        // "C:\dir\" → "C:\dir\\" inside quotes.
        let args = vec![wide("C:\\dir with space\\")];
        assert_eq!(
            text(&quote_command_line(&args).unwrap()),
            "\"C:\\dir with space\\\\\""
        );
    }

    #[test]
    fn backslashes_before_quote_double_plus_escape() {
        // a\"b → a\\\"b inside quotes (2*1+1 = 3 backslashes).
        let args = vec![wide("a\\\"b")];
        assert_eq!(text(&quote_command_line(&args).unwrap()), "\"a\\\\\\\"b\"");
    }

    #[test]
    fn bare_backslashes_stay_verbatim() {
        let args = vec![wide("C:\\Windows\\System32")];
        assert_eq!(
            text(&quote_command_line(&args).unwrap()),
            "C:\\Windows\\System32"
        );
    }

    #[test]
    fn empty_argv_rejected() {
        assert!(quote_command_line(&[]).is_err());
    }

    #[test]
    fn interior_nul_rejected() {
        let args = vec![wide("a\0b")];
        assert!(quote_command_line(&args).is_err());
    }

    #[test]
    fn env_block_sorted_and_terminated() {
        let vars = vec![
            ("PATH".to_string(), "C:\\Windows".to_string()),
            ("COMSPEC".to_string(), "C:\\cmd.exe".to_string()),
        ];
        let block = build_env_block(&vars).unwrap();
        let s = String::from_utf16(&block).unwrap();
        assert_eq!(s, "COMSPEC=C:\\cmd.exe\0PATH=C:\\Windows\0\0");
    }

    #[test]
    fn env_block_sort_is_case_insensitive() {
        let vars = vec![
            ("path".to_string(), "x".to_string()),
            ("COMSPEC".to_string(), "y".to_string()),
        ];
        let block = build_env_block(&vars).unwrap();
        let s = String::from_utf16(&block).unwrap();
        assert_eq!(s, "COMSPEC=y\0path=x\0\0");
    }

    #[test]
    fn env_block_skips_unrepresentable_keys() {
        let vars = vec![
            (String::new(), "x".to_string()),
            ("A=B".to_string(), "x".to_string()),
            ("OK".to_string(), "1".to_string()),
        ];
        let block = build_env_block(&vars).unwrap();
        let s = String::from_utf16(&block).unwrap();
        assert_eq!(s, "OK=1\0\0");
    }

    #[test]
    fn env_block_rejects_interior_nul() {
        let vars = vec![("A".to_string(), "x\0y".to_string())];
        assert!(build_env_block(&vars).is_err());
    }

    #[test]
    fn wide_null_appends_terminator() {
        let v = wide_null("cmd").unwrap();
        assert_eq!(v, vec![0x63, 0x6D, 0x64, 0]);
        assert!(wide_null("a\0b").is_err());
    }

    /// `std::fs::canonicalize` yields `\\?\C:\…` on Windows; children that
    /// parse their own cwd (cmd.exe: "UNC paths are not supported") choke
    /// on it, so child-facing text drops the prefix.
    #[test]
    fn child_path_strips_the_verbatim_prefix() {
        let cases = [
            (
                r"\\?\C:\Users\ci\AppData\Local\Temp\x",
                r"C:\Users\ci\AppData\Local\Temp\x",
            ),
            (r"\\?\UNC\server\share\dir", r"\\server\share\dir"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                child_path(std::path::Path::new(input)),
                std::path::PathBuf::from(expected),
                "{input} must be handed to a child as {expected}"
            );
        }
        // Already-plain paths are untouched (no slash rewriting).
        assert_eq!(
            child_path(std::path::Path::new(r"C:\Windows\System32")),
            std::path::PathBuf::from(r"C:\Windows\System32")
        );
        assert_eq!(
            child_path(std::path::Path::new("/tmp/work")),
            std::path::PathBuf::from("/tmp/work")
        );
    }

    /// Beyond the legacy limit the verbatim form is the only usable one, so
    /// it is kept rather than traded for a different failure.
    #[test]
    fn child_path_keeps_verbatim_form_when_too_long() {
        let long = format!(r"\\?\C:\{}", "d".repeat(300));
        assert_eq!(
            child_path(std::path::Path::new(&long)),
            std::path::PathBuf::from(&long)
        );
    }
}
