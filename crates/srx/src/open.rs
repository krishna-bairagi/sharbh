//! Zed CLI parity (`FF-165`): `srx [path[:line[:col]]]`, `--wait`, `--diff`, `--add`, `--new`,
//! stdin `-`, and validated SSH remote URIs with typed `argv` output.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Maximum positional targets accepted in one CLI invocation.
pub const MAX_OPEN_TARGETS: usize = 64;
/// Maximum `--diff` file pairs accepted in one CLI invocation.
pub const MAX_DIFF_PAIRS: usize = 16;
/// Maximum byte length for one CLI path or URI argument.
pub const MAX_CLI_ARG_BYTES: usize = 4_096;
/// Maximum UTF-8 bytes read from stdin when `-` is passed (`4 MiB`).
pub const MAX_STDIN_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted 1-based line or column index.
pub const MAX_LINE_OR_COL: u32 = 10_000_000;
/// Maximum byte length for an SSH username.
pub const MAX_SSH_USER_BYTES: usize = 64;
/// Maximum byte length for an SSH hostname.
pub const MAX_SSH_HOST_BYTES: usize = 253;

/// Window placement mode controlled by `--add` and `--new`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowMode {
    Reuse,
    Add,
    New,
}

impl WindowMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reuse => "reuse",
            Self::Add => "add",
            Self::New => "new",
        }
    }
}

/// 1-based line and optional column position in a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FileLocation {
    pub line: u32,
    pub column: Option<u32>,
}

/// Validated local file or directory path with an optional cursor location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalPathTarget {
    pub path: PathBuf,
    pub location: Option<FileLocation>,
}

/// Validated `ssh://[user@]host[:port]/path[:line[:col]]` remote target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshRemoteTarget {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub remote_path: String,
    pub location: Option<FileLocation>,
}

impl SshRemoteTarget {
    /// Returns the `[user@]host` destination argument.
    pub fn destination(&self) -> String {
        match &self.user {
            Some(user) => format!("{user}@{}", self.host),
            None => self.host.clone(),
        }
    }

    /// Builds a typed, shell-free `ssh` argument vector terminated with `--`.
    pub fn to_ssh_argv(&self) -> Vec<String> {
        let mut argv = vec![
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "ClearAllForwardings=yes".to_owned(),
        ];
        if let Some(port) = self.port {
            argv.push("-p".to_owned());
            argv.push(port.to_string());
        }
        argv.push("--".to_owned());
        argv.push(self.destination());
        argv
    }
}

/// Two validated local file paths for `--diff <OLD_PATH> <NEW_PATH>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffPair {
    pub old: LocalPathTarget,
    pub new: LocalPathTarget,
}

/// Parsed positional target for `srx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OpenTarget {
    Local(LocalPathTarget),
    Stdin,
    SshRemote(SshRemoteTarget),
}

/// Bounded summary of UTF-8 stdin content read via `-`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StdinCapture {
    pub bytes: usize,
    pub lines: usize,
    pub sha256: String,
}

/// Validated open request built from Zed-parity CLI flags and paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRequest {
    pub targets: Vec<OpenTarget>,
    pub diffs: Vec<DiffPair>,
    pub window_mode: WindowMode,
    pub wait: bool,
    pub sandbox: bool,
    pub add_dirs: Vec<PathBuf>,
}

/// Input arguments collected from the top-level CLI parser.
#[derive(Debug, Clone)]
pub struct OpenCliArgs {
    pub paths: Vec<String>,
    pub diff: Vec<String>,
    pub wait: bool,
    pub add: bool,
    pub new_window: bool,
    pub sandbox: bool,
    pub add_dirs: Vec<PathBuf>,
    pub output_format: String,
    pub state_dir: Option<PathBuf>,
    pub theme: Option<String>,
    pub font_profile: Option<String>,
    pub cvd_safe: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
struct TargetPlanDto {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_argv: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
struct DiffPairDto {
    old_path: String,
    new_path: String,
    old_exists: bool,
    new_exists: bool,
}

#[derive(Debug, Clone, Serialize)]
struct OpenDispatchPlan {
    status: &'static str,
    window_mode: WindowMode,
    wait: bool,
    sandbox: bool,
    add_dirs: Vec<String>,
    targets: Vec<TargetPlanDto>,
    diffs: Vec<DiffPairDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin: Option<StdinCapture>,
    ui_argv: Vec<String>,
}

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn validate_cli_str(raw: &str, label: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.len() > MAX_CLI_ARG_BYTES
        || raw
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(format!(
            "Invalid {label}: value is empty, exceeds {MAX_CLI_ARG_BYTES} bytes, or contains control or BiDi characters."
        ));
    }
    Ok(())
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn parse_positive_coord(raw: &str, kind: &str) -> Result<u32, String> {
    let val = raw
        .parse::<u32>()
        .map_err(|_| format!("Invalid {kind} number '{raw}'."))?;
    if val == 0 || val > MAX_LINE_OR_COL {
        return Err(format!(
            "Invalid {kind} number '{raw}': value must be between 1 and {MAX_LINE_OR_COL}."
        ));
    }
    Ok(val)
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn split_location_suffix(
    raw: &str,
    protect_windows_drive: bool,
) -> Result<(&str, Option<FileLocation>), String> {
    let min_colon_idx = if protect_windows_drive && has_windows_drive_prefix(raw) {
        2
    } else {
        0
    };

    let Some(last_colon) = raw.rfind(':') else {
        return Ok((raw, None));
    };
    if last_colon < min_colon_idx {
        return Ok((raw, None));
    }

    let last_seg = &raw[last_colon + 1..];
    if !is_ascii_digits(last_seg) {
        return Ok((raw, None));
    }

    let before_last = &raw[..last_colon];
    if let Some(prev_colon) = before_last.rfind(':')
        && prev_colon >= min_colon_idx
    {
        let mid_seg = &before_last[prev_colon + 1..];
        if is_ascii_digits(mid_seg) {
            let path_part = &before_last[..prev_colon];
            if path_part.is_empty() {
                return Err("Path before line and column numbers cannot be empty.".to_owned());
            }
            let line = parse_positive_coord(mid_seg, "line")?;
            let column = parse_positive_coord(last_seg, "column")?;
            return Ok((
                path_part,
                Some(FileLocation {
                    line,
                    column: Some(column),
                }),
            ));
        }
    }

    if before_last.is_empty() {
        return Err("Path before line number cannot be empty.".to_owned());
    }
    let line = parse_positive_coord(last_seg, "line")?;
    Ok((before_last, Some(FileLocation { line, column: None })))
}

/// Parses a local `path[:line[:col]]` argument, preferring an existing literal path on disk.
pub fn parse_local_path_target(raw: &str) -> Result<LocalPathTarget, String> {
    validate_cli_str(raw, "path")?;
    if Path::new(raw).exists() {
        return Ok(LocalPathTarget {
            path: PathBuf::from(raw),
            location: None,
        });
    }
    let (path_str, location) = split_location_suffix(raw, true)?;
    Ok(LocalPathTarget {
        path: PathBuf::from(path_str),
        location,
    })
}

fn validate_ssh_user(user: &str) -> Result<(), String> {
    if user.is_empty() || user.len() > MAX_SSH_USER_BYTES {
        return Err(format!(
            "Invalid SSH user: length must be between 1 and {MAX_SSH_USER_BYTES} bytes."
        ));
    }
    if user.starts_with('-') {
        return Err("Invalid SSH user: value cannot start with '-'.".to_owned());
    }
    if !user
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("Invalid SSH user '{user}': unsupported character."));
    }
    Ok(())
}

fn validate_ssh_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > MAX_SSH_HOST_BYTES {
        return Err(format!(
            "Invalid SSH host: length must be between 1 and {MAX_SSH_HOST_BYTES} bytes."
        ));
    }
    if host.starts_with('-') {
        return Err("Invalid SSH host: value cannot start with '-'.".to_owned());
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err(format!("Invalid IPv6 SSH host '{host}'."));
        }
        return Ok(());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(format!("Invalid SSH host '{host}'."));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("Invalid SSH host '{host}'."));
        }
    }
    Ok(())
}

fn validate_remote_path(raw: &str) -> Result<(String, Option<FileLocation>), String> {
    validate_cli_str(raw, "remote path")?;
    if !raw.starts_with('/') {
        return Err("Remote SSH path must start with '/'.".to_owned());
    }
    if raw.contains('\\') || raw.contains('?') || raw.contains('#') {
        return Err("Remote SSH path cannot contain '\\', '?', or '#'.".to_owned());
    }
    let (path_part, location) = split_location_suffix(raw, false)?;
    if path_part.split('/').any(|seg| seg == "..") {
        return Err("Remote SSH path cannot contain '..' traversal segments.".to_owned());
    }
    Ok((path_part.to_owned(), location))
}

/// Validates and parses an `ssh://[user@]host[:port]/path[:line[:col]]` remote URI.
pub fn parse_ssh_uri(raw: &str) -> Result<SshRemoteTarget, String> {
    validate_cli_str(raw, "SSH URI")?;
    let rest = raw
        .strip_prefix("ssh://")
        .ok_or_else(|| "Remote URI must start with 'ssh://'.".to_owned())?;
    let Some(slash_idx) = rest.find('/') else {
        return Err("SSH URI must include an absolute remote path after host.".to_owned());
    };
    let authority = &rest[..slash_idx];
    let raw_path = &rest[slash_idx..];
    if authority.is_empty() {
        return Err("SSH URI authority cannot be empty.".to_owned());
    }

    let (user, host_port) = match authority.split_once('@') {
        Some((raw_user, rest_host)) => {
            if rest_host.contains('@') {
                return Err("SSH URI authority cannot contain multiple '@' symbols.".to_owned());
            }
            if raw_user.contains(':') {
                return Err("Embedded SSH passwords in URIs are not allowed.".to_owned());
            }
            validate_ssh_user(raw_user)?;
            (Some(raw_user.to_owned()), rest_host)
        }
        None => (None, authority),
    };

    let (host, port) = if host_port.starts_with('[') {
        let Some(close_idx) = host_port.find(']') else {
            return Err("Unterminated IPv6 host bracket in SSH URI.".to_owned());
        };
        let host_slice = &host_port[..=close_idx];
        let remainder = &host_port[close_idx + 1..];
        let port = if remainder.is_empty() {
            None
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            let parsed = port_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid SSH port '{port_str}'."))?;
            if parsed == 0 {
                return Err("SSH port must be between 1 and 65535.".to_owned());
            }
            Some(parsed)
        } else {
            return Err("Invalid trailing characters after IPv6 host in SSH URI.".to_owned());
        };
        (host_slice, port)
    } else if let Some((h, port_str)) = host_port.rsplit_once(':') {
        let parsed = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid SSH port '{port_str}'."))?;
        if parsed == 0 {
            return Err("SSH port must be between 1 and 65535.".to_owned());
        }
        (h, Some(parsed))
    } else {
        (host_port, None)
    };

    validate_ssh_host(host)?;
    let (remote_path, location) = validate_remote_path(raw_path)?;

    Ok(SshRemoteTarget {
        user,
        host: host.to_owned(),
        port,
        remote_path,
        location,
    })
}

fn has_uri_scheme(raw: &str) -> bool {
    let Some((scheme, _)) = raw.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Parses one positional target string into an [`OpenTarget`].
pub fn parse_open_target(raw: &str) -> Result<OpenTarget, String> {
    if raw == "-" {
        return Ok(OpenTarget::Stdin);
    }
    validate_cli_str(raw, "target")?;
    if raw.starts_with("ssh://") {
        return Ok(OpenTarget::SshRemote(parse_ssh_uri(raw)?));
    }
    if has_uri_scheme(raw) {
        return Err(format!(
            "Unsupported URI scheme in '{raw}'. Use ssh://[user@]host[:port]/path."
        ));
    }
    Ok(OpenTarget::Local(parse_local_path_target(raw)?))
}

/// Reads bounded UTF-8 text from an input reader and computes its SHA-256 digest.
pub fn read_bounded_stdin<R: Read>(reader: R, max_bytes: usize) -> Result<StdinCapture, String> {
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading stdin: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("Stdin input exceeds {max_bytes} byte cap."));
    }
    if buf.contains(&0) {
        return Err("Stdin input cannot contain NUL bytes.".to_owned());
    }
    let text =
        String::from_utf8(buf).map_err(|_| "Stdin input must be valid UTF-8 text.".to_owned())?;
    let digest = Sha256::digest(text.as_bytes());
    let mut sha256 = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut sha256, "{byte:02x}");
    }
    Ok(StdinCapture {
        bytes: text.len(),
        lines: text.lines().count(),
        sha256,
    })
}

/// Validates CLI flags and targets into an [`OpenRequest`].
pub fn build_open_request(args: &OpenCliArgs) -> Result<OpenRequest, String> {
    if args.add && args.new_window {
        return Err("Flags --add and --new cannot be combined.".to_owned());
    }
    if args.paths.len() > MAX_OPEN_TARGETS {
        return Err(format!("Target count exceeds maximum limit of {MAX_OPEN_TARGETS}."));
    }
    if !args.diff.len().is_multiple_of(2) {
        return Err("Flag --diff requires pairs of OLD_PATH and NEW_PATH.".to_owned());
    }
    let diff_count = args.diff.len() / 2;
    if diff_count > MAX_DIFF_PAIRS {
        return Err(format!("Diff pair count exceeds maximum limit of {MAX_DIFF_PAIRS}."));
    }

    let mut targets = Vec::with_capacity(args.paths.len());
    let mut seen_stdin = false;
    for raw in &args.paths {
        let target = parse_open_target(raw)?;
        if matches!(target, OpenTarget::Stdin) {
            if seen_stdin {
                return Err("Stdin target '-' can appear only once.".to_owned());
            }
            seen_stdin = true;
        }
        targets.push(target);
    }

    let mut diffs = Vec::with_capacity(diff_count);
    for pair in args.diff.chunks_exact(2) {
        let old_raw = &pair[0];
        let new_raw = &pair[1];
        if old_raw == "-" || new_raw == "-" || has_uri_scheme(old_raw) || has_uri_scheme(new_raw) {
            return Err("Flag --diff accepts local file paths only.".to_owned());
        }
        diffs.push(DiffPair {
            old: parse_local_path_target(old_raw)?,
            new: parse_local_path_target(new_raw)?,
        });
    }

    for dir in &args.add_dirs {
        validate_cli_str(&dir.to_string_lossy(), "--add-dir")?;
    }

    let window_mode = if args.add {
        WindowMode::Add
    } else if args.new_window {
        WindowMode::New
    } else {
        WindowMode::Reuse
    };

    if args.wait && targets.is_empty() && diffs.is_empty() {
        return Err("Flag --wait requires at least one path or --diff pair.".to_owned());
    }
    if args.add && targets.is_empty() && diffs.is_empty() {
        return Err("Flag --add requires at least one path or --diff pair.".to_owned());
    }

    Ok(OpenRequest {
        targets,
        diffs,
        window_mode,
        wait: args.wait,
        sandbox: args.sandbox,
        add_dirs: args.add_dirs.clone(),
    })
}

/// Builds typed, shell-free `srx-ui` launch arguments for an [`OpenRequest`].
pub fn build_ui_launch_argv(req: &OpenRequest, args: &OpenCliArgs) -> Vec<String> {
    let mut argv = vec!["--window".to_owned()];
    if let Some(workspace) = first_workspace_hint(req) {
        argv.push("--workspace".to_owned());
        argv.push(workspace.to_string_lossy().into_owned());
    }
    if let Some(ref state_dir) = args.state_dir {
        argv.push("--state-dir".to_owned());
        argv.push(state_dir.to_string_lossy().into_owned());
    }
    if let Some(ref theme) = args.theme {
        argv.push("--theme".to_owned());
        argv.push(theme.clone());
    }
    if let Some(ref font_profile) = args.font_profile {
        argv.push("--font-profile".to_owned());
        argv.push(font_profile.clone());
    }
    if args.cvd_safe == Some(true) {
        argv.push("--cvd-safe".to_owned());
    }
    argv
}

fn first_workspace_hint(req: &OpenRequest) -> Option<PathBuf> {
    for target in &req.targets {
        if let OpenTarget::Local(local) = target {
            if local.path.is_dir() {
                return Some(local.path.clone());
            }
            if let Some(parent) = local.path.parent()
                && !parent.as_os_str().is_empty()
            {
                return Some(parent.to_path_buf());
            }
            return Some(PathBuf::from("."));
        }
    }
    if let Some(pair) = req.diffs.first() {
        if let Some(parent) = pair.old.path.parent()
            && !parent.as_os_str().is_empty()
        {
            return Some(parent.to_path_buf());
        }
        return Some(PathBuf::from("."));
    }
    req.add_dirs.first().cloned()
}

fn to_target_dto(target: &OpenTarget) -> TargetPlanDto {
    match target {
        OpenTarget::Local(local) => TargetPlanDto {
            kind: "local",
            path: Some(local.path.to_string_lossy().into_owned()),
            line: local.location.map(|l| l.line),
            column: local.location.and_then(|l| l.column),
            user: None,
            host: None,
            port: None,
            remote_path: None,
            ssh_argv: None,
        },
        OpenTarget::Stdin => TargetPlanDto {
            kind: "stdin",
            path: Some("-".to_owned()),
            line: None,
            column: None,
            user: None,
            host: None,
            port: None,
            remote_path: None,
            ssh_argv: None,
        },
        OpenTarget::SshRemote(remote) => TargetPlanDto {
            kind: "ssh_remote",
            path: None,
            line: remote.location.map(|l| l.line),
            column: remote.location.and_then(|l| l.column),
            user: remote.user.clone(),
            host: Some(remote.host.clone()),
            port: remote.port,
            remote_path: Some(remote.remote_path.clone()),
            ssh_argv: Some(remote.to_ssh_argv()),
        },
    }
}

/// Runs the Zed-parity open/diff/stdin/remote CLI path.
pub fn cmd_open(args: OpenCliArgs) -> Result<ExitCode, String> {
    let req = build_open_request(&args)?;
    let needs_stdin = req.targets.iter().any(|t| matches!(t, OpenTarget::Stdin));
    let stdin_capture = if needs_stdin {
        Some(read_bounded_stdin(std::io::stdin().lock(), MAX_STDIN_BYTES)?)
    } else {
        None
    };

    let ui_argv = build_ui_launch_argv(&req, &args);
    let plan = OpenDispatchPlan {
        status: "accepted",
        window_mode: req.window_mode,
        wait: req.wait,
        sandbox: req.sandbox,
        add_dirs: req
            .add_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        targets: req.targets.iter().map(to_target_dto).collect(),
        diffs: req
            .diffs
            .iter()
            .map(|d| DiffPairDto {
                old_path: d.old.path.to_string_lossy().into_owned(),
                new_path: d.new.path.to_string_lossy().into_owned(),
                old_exists: d.old.path.exists(),
                new_exists: d.new.path.exists(),
            })
            .collect(),
        stdin: stdin_capture,
        ui_argv,
    };

    let fmt = args.output_format.to_ascii_lowercase();
    match fmt.as_str() {
        "json" => {
            let txt = serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?;
            println!("{txt}");
        }
        "stream-json" => {
            let event = serde_json::json!({
                "event": "open_accepted",
                "window_mode": plan.window_mode,
                "wait": plan.wait,
                "target_count": plan.targets.len(),
                "diff_count": plan.diffs.len(),
                "stdin_bytes": plan.stdin.as_ref().map_or(0, |s| s.bytes),
            });
            println!("{event}");
        }
        _ => {
            let stdin_bytes = plan.stdin.as_ref().map_or(0, |s| s.bytes);
            println!(
                "Accepted open request (targets={}, diffs={}, mode={}, wait={}, stdin_bytes={}).",
                plan.targets.len(),
                plan.diffs.len(),
                plan.window_mode.as_str(),
                plan.wait,
                stdin_bytes
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_local_path_line_and_column() -> Result<(), String> {
        let plain = parse_local_path_target("src/main.rs")?;
        assert_eq!(plain.path, PathBuf::from("src/main.rs"));
        assert_eq!(plain.location, None);

        let with_line = parse_local_path_target("src/main.rs:42")?;
        assert_eq!(with_line.path, PathBuf::from("src/main.rs"));
        assert_eq!(
            with_line.location,
            Some(FileLocation {
                line: 42,
                column: None
            })
        );

        let with_col = parse_local_path_target("src/main.rs:42:7")?;
        assert_eq!(with_col.path, PathBuf::from("src/main.rs"));
        assert_eq!(
            with_col.location,
            Some(FileLocation {
                line: 42,
                column: Some(7)
            })
        );

        let win_plain = parse_local_path_target(r"C:\repo\src\lib.rs")?;
        assert_eq!(win_plain.path, PathBuf::from(r"C:\repo\src\lib.rs"));
        assert_eq!(win_plain.location, None);

        let win_loc = parse_local_path_target(r"C:\repo\src\lib.rs:12:5")?;
        assert_eq!(win_loc.path, PathBuf::from(r"C:\repo\src\lib.rs"));
        assert_eq!(
            win_loc.location,
            Some(FileLocation {
                line: 12,
                column: Some(5)
            })
        );

        assert!(parse_local_path_target("src/main.rs:0").is_err());
        assert!(parse_local_path_target("src/main.rs:10:0").is_err());
        assert!(parse_local_path_target(":42").is_err());
        Ok(())
    }

    #[test]
    fn parses_and_validates_ssh_uris_with_typed_argv() -> Result<(), String> {
        let parsed = parse_ssh_uri("ssh://alice@dev.example.com:2222/srv/app/lib.rs:18:4")?;
        assert_eq!(parsed.user.as_deref(), Some("alice"));
        assert_eq!(parsed.host, "dev.example.com");
        assert_eq!(parsed.port, Some(2222));
        assert_eq!(parsed.remote_path, "/srv/app/lib.rs");
        assert_eq!(
            parsed.location,
            Some(FileLocation {
                line: 18,
                column: Some(4)
            })
        );
        assert_eq!(
            parsed.to_ssh_argv(),
            vec![
                "-o",
                "BatchMode=yes",
                "-o",
                "ClearAllForwardings=yes",
                "-p",
                "2222",
                "--",
                "alice@dev.example.com"
            ]
        );

        let ipv6 = parse_ssh_uri("ssh://[2001:db8::1]:2200/workspace/main.rs")?;
        assert_eq!(ipv6.host, "[2001:db8::1]");
        assert_eq!(ipv6.port, Some(2200));
        assert_eq!(ipv6.remote_path, "/workspace/main.rs");

        for bad in [
            "ssh://-oProxyCommand=id@evil.com/repo",
            "ssh://user@-oProxyCommand=id/repo",
            "ssh://user:secret@example.com/repo",
            "ssh://example.com:0/repo",
            "ssh://example.com/repo/../etc/passwd",
            "ssh://example.com/repo?cmd=id",
            "ssh://example.com",
            "ssh://user@a@b/repo",
            "http://example.com/repo",
        ] {
            assert!(parse_open_target(bad).is_err(), "must reject {bad}");
        }
        Ok(())
    }

    #[test]
    fn reads_bounded_stdin_and_rejects_oversized_or_nul() -> Result<(), String> {
        let cap = read_bounded_stdin(Cursor::new(b"alpha\nbeta\n"), 64)?;
        assert_eq!(cap.bytes, 11);
        assert_eq!(cap.lines, 2);
        assert_eq!(cap.sha256.len(), 64);

        assert!(read_bounded_stdin(Cursor::new(b"0123456789"), 4).is_err());
        assert!(read_bounded_stdin(Cursor::new(b"bad\0byte"), 64).is_err());
        Ok(())
    }
}
