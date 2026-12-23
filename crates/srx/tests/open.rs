#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

fn srx_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_srx"))
}

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-open-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn open_path_with_line_column_add_and_wait_json() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("loc")?;
    let file = dir.join("sample.rs");
    std::fs::write(&file, "fn main() {}\n")?;
    let arg = format!("{}:42:7", file.display());

    let out = srx_cmd()
        .args(["--output-format", "json", "--add", "--wait", &arg])
        .output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["status"], "accepted");
    assert_eq!(json["window_mode"], "add");
    assert_eq!(json["wait"], true);
    assert_eq!(json["targets"][0]["kind"], "local");
    assert_eq!(json["targets"][0]["path"], file.display().to_string());
    assert_eq!(json["targets"][0]["line"], 42);
    assert_eq!(json["targets"][0]["column"], 7);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn open_diff_pair_and_new_window() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("diff")?;
    let left = dir.join("old.rs");
    let right = dir.join("new.rs");
    std::fs::write(&left, "let a = 1;\n")?;
    std::fs::write(&right, "let a = 2;\n")?;

    let out = srx_cmd()
        .args(["--output-format", "json", "--new", "--diff"])
        .arg(&left)
        .arg(&right)
        .output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["window_mode"], "new");
    assert_eq!(json["diffs"][0]["old_path"], left.display().to_string());
    assert_eq!(json["diffs"][0]["new_path"], right.display().to_string());
    assert_eq!(json["diffs"][0]["old_exists"], true);
    assert_eq!(json["diffs"][0]["new_exists"], true);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn open_stdin_dash_reads_utf8_and_hashes() -> Result<(), Box<dyn std::error::Error>> {
    let mut child = srx_cmd()
        .args(["--output-format", "json", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"line one\nline two\n")?;
    }
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["targets"][0]["kind"], "stdin");
    assert_eq!(json["stdin"]["bytes"], 18);
    assert_eq!(json["stdin"]["lines"], 2);
    assert_eq!(json["stdin"]["sha256"].as_str().map(str::len), Some(64));
    Ok(())
}

#[test]
fn open_ssh_uri_emits_typed_argv_and_rejects_injection() -> Result<(), Box<dyn std::error::Error>> {
    let out = srx_cmd()
        .args([
            "--output-format",
            "json",
            "ssh://alice@dev.example.com:2222/workspace/app/main.rs:15:3",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["targets"][0]["kind"], "ssh_remote");
    assert_eq!(json["targets"][0]["user"], "alice");
    assert_eq!(json["targets"][0]["host"], "dev.example.com");
    assert_eq!(json["targets"][0]["port"], 2222);
    assert_eq!(json["targets"][0]["remote_path"], "/workspace/app/main.rs");
    assert_eq!(json["targets"][0]["line"], 15);
    assert_eq!(json["targets"][0]["column"], 3);
    assert_eq!(
        json["targets"][0]["ssh_argv"],
        serde_json::json!([
            "-o",
            "BatchMode=yes",
            "-o",
            "ClearAllForwardings=yes",
            "-p",
            "2222",
            "--",
            "alice@dev.example.com"
        ])
    );

    for bad_uri in [
        "ssh://-oProxyCommand=id@evil.example/repo",
        "ssh://user@-oProxyCommand=id/repo",
        "ssh://user:pass@dev.example.com/repo",
        "ssh://dev.example.com/repo/../../etc/passwd",
        "ssh://dev.example.com/repo\u{202E}txt",
        "https://example.com/file.rs",
    ] {
        let bad_out = srx_cmd().arg(bad_uri).output()?;
        assert!(
            !bad_out.status.success(),
            "srx must reject unsafe URI: {bad_uri}"
        );
    }
    Ok(())
}

#[test]
fn open_flag_conflicts_and_validation_errors() -> Result<(), Box<dyn std::error::Error>> {
    let conflict = srx_cmd().args(["--add", "--new", "src/main.rs"]).output()?;
    assert!(!conflict.status.success(), "--add and --new must conflict");

    let wait_only = srx_cmd().arg("--wait").output()?;
    assert!(!wait_only.status.success(), "--wait without targets must fail");

    let dup_stdin = srx_cmd().args(["-", "-"]).output()?;
    assert!(!dup_stdin.status.success(), "duplicate stdin target '-' must fail");

    let bidi_path = srx_cmd().arg("src/main\u{202E}rs").output()?;
    assert!(!bidi_path.status.success(), "BiDi path must be rejected");

    let bad_diff = srx_cmd()
        .args(["--diff", "ssh://dev.example.com/a.rs", "b.rs"])
        .output()?;
    assert!(!bad_diff.status.success(), "--diff must reject remote SSH URIs");
    Ok(())
}

#[test]
fn subcommands_still_work_with_global_flags() -> Result<(), Box<dyn std::error::Error>> {
    let out = srx_cmd()
        .args(["--theme", "sharbh-dark", "surface", "--tui", "--json"])
        .output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["selected"], "Tui");
    Ok(())
}
