#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Unified Sharbh terminal binary (`srx`): interactive TUI on a TTY, scriptable CLI otherwise.

mod acp;
mod antigravity_cli;
mod audit;
mod bots;
mod client;
mod hub;
mod mcp;
mod open;
mod orca_cli;
mod report;
mod workers;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use sha2::{Digest, Sha256};
use srx_icons::theme::{
    AnsiTokens, OutputCapability, ResolveInput, ResolvedTheme, TOKENS_SCHEMA_SHA256, ThemeFamily,
    ThemeId, ThemeResolver, detect_output_capability, format_ansi_fg, format_safety_capsule_line,
    spec_for,
};
use srx_icons::{DefaultIconRegistry, IconMode, IconRegistry};
use srx_kernel::{
    ConfigResolver, DefaultConfigResolver, DefaultPlanEngine, KernelError, MAX_PLAN_DOC_BYTES,
    PlanEngine, build_plan_edges, parse_style_config_layers, sync_readme_guarded_blocks,
};
use srx_kit::fonts::{
    FontFallbackReason, ResolvedFontProfile, SHARBH_NF_EXPECTED_FILES, audit_ttf_cleanroom,
    default_sidecar_font_dirs, parse_manifest_hashes, resolve_desktop_font_profile,
    sha256_hex as kit_sha256_hex, user_font_install_dir,
};
use srx_policy::{CedarPolicyEngine, PolicyContext, PolicyEngine, PolicyRequest};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, PlanDiagnostic, PlanItemSummary, PlanKind,
    SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use srx_sandbox::{LocalSandboxProvider, run_doctor_probes};
use srx_sys::{AdvisoryFileLock, ConfinedDir, FileLock, NativeFs, OsFs, SysError};
use std::collections::BTreeSet;
use std::io::{ErrorKind, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "srx",
    version,
    about = "Unified Sharbh terminal UI (TTY) and scriptable CLI (subcommands or piped output).",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Override active built-in theme slug (e.g. sharbh-dark, patra-light, shulni, prangri, hc-dark).
    #[arg(long, global = true)]
    theme: Option<String>,
    /// Explicitly enable or disable CVD-safe signal colors.
    #[arg(long, global = true)]
    cvd_safe: Option<bool>,
    /// Force ASCII-only status icons.
    #[arg(long, global = true)]
    ascii_icons: bool,
    /// Opt into Sharbh Nerd Font PUA status glyphs.
    #[arg(long, global = true)]
    nerd_font: bool,
    /// Override active font profile (system-native, sharbh-nf, sharbh-nf-mono, sharbh-go).
    #[arg(long, global = true)]
    font_profile: Option<String>,
    /// Start interactive TUI in compact single-pane mode for 80x24 SSH sessions.
    #[arg(long)]
    mini: bool,
    /// Run a headless TUI smoke render and exit.
    #[arg(long)]
    smoke_render: bool,
    /// Connect interactive TUI to a live srxd daemon state directory.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Force OS terminal sandbox for the session.
    #[arg(long)]
    sandbox: bool,
    /// Structured non-interactive output format (text, json, stream-json).
    #[arg(long, global = true, default_value = "text")]
    output_format: String,
    /// Attach an extra workspace directory (repeatable).
    #[arg(long = "add-dir", global = true)]
    add_dirs: Vec<PathBuf>,
    /// Run a non-interactive one-shot prompt and exit.
    #[arg(short = 'p', long = "prompt")]
    prompt: Option<String>,
    /// Wait for opened files or diff sessions to finish before exit.
    #[arg(short = 'w', long)]
    wait: bool,
    /// Open a two-file diff comparison (repeatable).
    #[arg(
        long,
        num_args = 2,
        value_names = ["OLD_PATH", "NEW_PATH"],
        action = clap::ArgAction::Append
    )]
    diff: Vec<String>,
    /// Add targets to the current workspace window.
    #[arg(short = 'a', long, conflicts_with = "new_window")]
    add: bool,
    /// Open targets in a new workspace window.
    #[arg(short = 'n', long = "new", conflicts_with = "add")]
    new_window: bool,
    /// File paths (`path[:line[:col]]`), `-` for stdin, or validated `ssh://` remote URIs.
    #[arg(value_name = "PATH")]
    paths: Vec<String>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run non-destructive host sandbox and policy diagnostics.
    Doctor {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        sarif: bool,
        #[arg(long)]
        verify_local: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Manage the local resident srxd daemon.
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Show resolved fail-closed configuration layers.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Evaluate Cedar policy rules and show remediation cards.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Read Git-native Markdown plans under plan/.
    Plan {
        #[command(subcommand)]
        action: PlanAction,
    },
    /// Print zero-edit shell integration script for OSC 133 marks.
    ShellInit {
        #[arg(value_enum)]
        shell: ShellArg,
    },
    /// Resolve automatic surface selection across CLI, TUI, GUI, Web, and TV.
    Surface {
        #[arg(long)]
        tui: bool,
        #[arg(long)]
        ui: bool,
        #[arg(long)]
        web: bool,
        #[arg(long)]
        kiosk_tv: bool,
        #[arg(long)]
        json: bool,
    },
    /// Draft, validate, redact, and file bug or feature reports.
    Report {
        #[command(subcommand)]
        action: report::ReportAction,
    },
    /// Manage isolated Git worktree cards.
    Worktree {
        #[command(subcommand)]
        action: orca_cli::WorktreeAction,
    },
    /// Manage multi-agent orchestration runs.
    Run {
        #[command(subcommand)]
        action: orca_cli::RunAction,
    },
    /// Manage DAG tasks inside an orchestration run.
    Task {
        #[command(subcommand)]
        action: orca_cli::TaskAction,
    },
    /// Start or settle worker dispatches.
    Worker {
        #[command(subcommand)]
        action: orca_cli::WorkerAction,
    },
    /// Exchange FIFO messages across workers.
    Inbox {
        #[command(subcommand)]
        action: orca_cli::InboxAction,
    },
    /// Create and resolve first-wins decision gates.
    Gate {
        #[command(subcommand)]
        action: orca_cli::GateAction,
    },
    /// Spawn and control live OS PTY sessions.
    Session {
        #[command(subcommand)]
        action: orca_cli::SessionAction,
    },
    /// Review and decide pending approvals.
    Approval {
        #[command(subcommand)]
        action: orca_cli::ApprovalAction,
    },
    /// Manage paired mobile, tablet, web, and TV devices.
    Pair {
        #[command(subcommand)]
        action: orca_cli::PairAction,
    },
    /// Manage self-hosted bots, imports, webhooks, upkeep, and offline bot-eval.
    Bots {
        #[command(subcommand)]
        action: bots::BotsAction,
    },
    /// List, inspect, or preview built-in Sharbh Trinity themes.
    Theme {
        #[command(subcommand)]
        action: ThemeAction,
    },
    /// Inspect, verify, preview, or install Sharbh MIT Nerd Fonts.
    Font {
        #[command(subcommand)]
        action: FontAction,
    },
    /// Run a read-only two-stage blind hyperplan over IPC (zero srx-agent linkage).
    Hyperplan {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        max_rounds: Option<u32>,
        #[arg(long)]
        council: bool,
        #[arg(long)]
        preset: Option<String>,
        topic: Vec<String>,
    },
    /// Dispatch a multi-task /work DAG manifest over IPC (0x0138, zero srx-agent linkage).
    Work {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long)]
        verify_cmd: Option<String>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        max_concurrency: Option<u8>,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        topic: Vec<String>,
    },
    /// Start a unified persistent /loop run over IPC (0x0139, alias: goal).
    #[command(visible_alias = "goal")]
    Loop {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        task_key: Option<String>,
        #[arg(long)]
        verify: Option<String>,
        #[arg(long)]
        max_generations: Option<u32>,
        #[arg(long)]
        max_attempts: Option<u32>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        topic: Vec<String>,
    },
    Brainstorm {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        max_rounds: Option<u32>,
        topic: Vec<String>,
    },
    /// Query the offline code map over IPC (0x0800..=0x08FF).
    Map {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long)]
        max_rounds: Option<u32>,
        topic: Vec<String>,
    },
    /// Serve the origin-isolated web workspace or mint a PairingTicket.
    Web {
        #[command(subcommand)]
        action: WebAction,
    },
    /// Import or inspect local GGUF model weights via srxd.
    Model {
        #[command(subcommand)]
        action: ModelAction,
    },
    /// Verify static signed Sharbh Hub snapshots and UserPinned model specs offline.
    Hub {
        #[command(subcommand)]
        action: hub::HubAction,
    },
    /// Inspect local-first routing decisions via srxd.
    Route {
        #[command(subcommand)]
        action: RouteAction,
    },
    /// Inspect and control the local LLM inference supervisor.
    Llm {
        #[command(subcommand)]
        action: LlmAction,
    },
    /// Inspect the out-of-process srx-index worker via srxd.
    Index {
        #[command(subcommand)]
        action: workers::IndexAction,
    },
    /// Inspect and self-test the out-of-process srx-verify worker via srxd.
    Verify {
        #[command(subcommand)]
        action: workers::VerifyAction,
    },
    /// Inspect and probe the out-of-process srx-relay worker via srxd.
    Relay {
        #[command(subcommand)]
        action: workers::RelayAction,
    },
    /// Register, pin, inspect, and probe stdio MCP servers via srxd.
    Mcp {
        #[command(subcommand)]
        action: mcp::McpAction,
    },
    /// Verify and inspect the tamper-evident srx-audit.db ledger.
    Audit {
        #[command(subcommand)]
        action: audit::AuditAction,
    },
    /// Run local 16 GiB inference verification benchmark inside the repository.
    Bench {
        #[arg(long)]
        verify_16gb: bool,
        #[arg(long, default_value = "llama-server")]
        engine: String,
        #[arg(long)]
        model: Option<PathBuf>,
        #[arg(long)]
        worker_bin: Option<PathBuf>,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long, default_value_t = 1800)]
        duration_secs: u64,
        #[arg(long)]
        corpus: Option<PathBuf>,
        #[arg(long, default_value_t = true)]
        with_cargo_check: bool,
    },
    /// Run Sharbh academic research sweeps, catalog checks, and citation audits inside the repository.
    Research {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Discover ADEs, audit dossiers, and run strict product-depth checks inside the repository.
    Scout {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the Agent Client Protocol (ACP v2) JSON-RPC server over stdin/stdout.
    Acp {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        sandbox: bool,
    },
    /// Show model usage, token spend, caps, active sessions, and circuit breaker state.
    Usage {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Manage cron and one-shot scheduled tasks.
    Schedule {
        #[command(subcommand)]
        action: antigravity_cli::ScheduleAction,
    },
    /// Control isolated out-of-process browser profiles (blocks password-manager vault domains).
    Browser {
        #[command(subcommand)]
        action: antigravity_cli::BrowserAction,
    },
    /// List or search installed rules, skills, plugins, hooks, and MCP configs.
    Plugin {
        #[command(subcommand)]
        action: antigravity_cli::PluginAction,
    },
    /// Fork an active or completed session into the same folder or an isolated worktree.
    Fork {
        session_id: String,
        #[arg(long)]
        turn: Option<u32>,
        #[arg(long)]
        worktree: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ModelAction {
    /// Import a local .gguf file into the CAS weight directory.
    Import {
        path: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RouteAction {
    /// Explain how srxd routes one intent and egress tier.
    Explain {
        #[arg(long)]
        intent: String,
        #[arg(long)]
        egress: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum LlmAction {
    /// Query current LLM supervisor status.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Roll the LLM engine mode back to Interop via admin.sock.
    Rollback {
        #[arg(long)]
        to_interop: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Clear quarantine state for one worker or account UUID via admin.sock.
    ResetQuarantine {
        #[arg(long)]
        worker: Option<String>,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Predict memory fit from a local GGUF model header (`srx-llm fit`).
    Fit {
        path: PathBuf,
        #[arg(long, default_value_t = 8_192)]
        ctx: u32,
        #[arg(long)]
        budget_mib: Option<u32>,
        #[arg(long)]
        bandwidth_gbs: Option<f64>,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        calibration_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Rank permissive local models for detected host hardware (`srx-llm recommend`).
    Recommend {
        #[arg(long, default_value = "coding")]
        use_case: String,
        #[arg(long)]
        ctx: Option<u32>,
        #[arg(long)]
        budget_mib: Option<u32>,
        #[arg(long)]
        bandwidth_gbs: Option<f64>,
        #[arg(long)]
        idle: bool,
        #[arg(long, default_value_t = 5)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum WebAction {
    /// Start the origin-isolated loopback HTTP/1.1 workspace server (`srx-web`).
    Serve {
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: String,
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long = "relay-url")]
        relay_urls: Vec<String>,
        #[arg(long, default_value = "AirgapLocal")]
        egress: String,
        #[arg(long)]
        allow_remote: bool,
    },
    /// Mint a short-lived Ed25519-signed PairingTicket (`<= 120 s` TTL).
    PairTicket {
        #[arg(long, default_value_t = 60)]
        ttl_secs: u64,
        #[arg(long)]
        relay_hint: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ThemeAction {
    /// List all 10 symmetric families and 2 high-contrast baselines.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show the currently resolved theme, source, and telemetry.
    Current {
        #[arg(long)]
        json: bool,
    },
    /// Preview one theme with a Shulni (.sn) code specimen and ANSI swatches.
    Preview { slug: String },
}

#[derive(Debug, Subcommand)]
enum FontAction {
    /// Show resolved font profile, sidecar status, and PUA glyph audit.
    Status {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Verify clean-room MIT license, checksums, and SHA-256 parity.
    Check {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Render a terminal specimen with icons, ligatures, and scripts.
    Preview {
        #[arg(long)]
        all_modes: bool,
    },
    /// Verify and install all 14 Sharbh MIT Nerd Fonts locally.
    Install {
        #[arg(long)]
        from: Option<PathBuf>,
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Locate or generate the offline HTML font specimen page.
    Specimen {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum DaemonAction {
    /// Start the local resident srxd daemon.
    Start {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect live status of the local srxd daemon.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Stop the local srxd daemon over the Admin socket.
    Stop {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Print effective configuration layers.
    Show {
        #[arg(long)]
        defaults: bool,
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyAction {
    /// Test one Cedar policy evaluation request.
    Test {
        action: String,
        #[arg(long, default_value = "Agent")]
        principal: String,
        #[arg(long)]
        tainted: bool,
        #[arg(long)]
        protected_path: bool,
        #[arg(long, default_value = "PairXp")]
        autonomy: String,
        #[arg(long, default_value = "Tier2OsSandbox")]
        sandbox: String,
        #[arg(long, default_value = "AirgapLocal")]
        egress: String,
        #[arg(long)]
        json: bool,
    },
    /// Emit a three-line BlockExplainCard for one action.
    Explain {
        action: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PlanDepAction {
    /// Add a dependency edge (`blocker_key -> key`).
    Add {
        key: String,
        blocker_key: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a dependency edge (`blocker_key -> key`).
    Remove {
        key: String,
        blocker_key: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PlanAction {
    /// List plan items under the repository root or live srxd.
    List {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a new plan task via live srxd.
    Create {
        key: String,
        title: Vec<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        priority: Option<String>,
        #[arg(long)]
        epic: Option<String>,
        #[arg(long = "depends-on")]
        depends_on: Vec<String>,
        #[arg(long = "label")]
        labels: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Update a plan task status via live srxd.
    Status {
        key: String,
        status: String,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add or remove a plan task dependency via live srxd.
    Dep {
        #[command(subcommand)]
        action: PlanDepAction,
    },
    /// Show one plan task metadata and redacted Markdown body via live srxd.
    Show {
        key: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Edit one plan task title, priority, or Markdown body via live srxd.
    Edit {
        key: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        priority: Option<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Delete one unblocked plan task via live srxd.
    Delete {
        key: String,
        #[arg(long)]
        expected_blake3: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Validate plan items and dependency graph under plan/.
    Check {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Print guarded Markdown blocks and Mermaid graph for plan/.
    Graph {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Update guarded blocks in plan/README.md safely inside the repository root.
    Sync {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, conflicts_with = "check")]
        dry_run: bool,
        #[arg(long, conflicts_with = "dry_run")]
        check: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShellArg {
    Zsh,
    Bash,
    Fish,
    Nushell,
    Sh,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

struct CliThemeContext {
    resolved: ResolvedTheme,
    output_cap: OutputCapability,
    icon_mode: IconMode,
    font_resolution: ResolvedFontProfile,
    legacy_icons_theme_warning: bool,
    rejected_repo_style_keys: Vec<String>,
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0x10000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

fn open_regular_nofollow_main(path: &Path) -> Result<std::fs::File, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed stating {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Path '{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Opened path '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "Path '{}' changed between stat and open",
                path.display()
            ));
        }
    }
    Ok(file)
}

fn read_capped_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = open_regular_nofollow_main(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File '{}' exceeds {max_bytes} byte cap",
            path.display()
        ));
    }
    Ok(buf)
}

fn read_capped_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    let buf = read_capped_bytes(path, max_bytes).ok()?;
    String::from_utf8(buf).ok()
}

fn read_confined_repo_utf8(repo_root: &Path, rel_path: &str, max_bytes: u64) -> Option<String> {
    let dir = ConfinedDir::open(repo_root).ok()?;
    let bytes = NativeFs.read_capped_under(&dir, rel_path, max_bytes).ok()?;
    String::from_utf8(bytes).ok()
}

fn user_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("srx/config.toml"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home).join(".config/srx/config.toml"));
    }
    None
}

fn icon_mode_slug(mode: IconMode) -> &'static str {
    match mode {
        IconMode::AsciiOnly => "ascii",
        IconMode::BmpUnicode => "bmp",
        IconMode::NerdFontOptIn => "nerd-font",
    }
}

fn resolve_cli_theme(
    cli_theme: Option<&str>,
    cli_cvd_safe: Option<bool>,
    ascii_icons: bool,
    cli_nerd_font: bool,
    cli_font_profile: Option<&str>,
    repo_dir: Option<&Path>,
) -> CliThemeContext {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let term = std::env::var("TERM").ok();
    let colorterm = std::env::var("COLORTERM").ok();
    let env_srx_theme = std::env::var("SRX_THEME").ok().filter(|s| !s.is_empty());

    let user_raw = user_config_path().and_then(|p| read_capped_utf8(&p, 256 * 1024));
    let repo_root = repo_dir
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok());
    let repo_raw = repo_root
        .as_deref()
        .and_then(|r| read_confined_repo_utf8(r, ".srx/config.toml", 64 * 1024));
    let style_cfg = parse_style_config_layers(None, user_raw.as_deref(), repo_raw.as_deref());

    let explicit_cvd_safe = cli_cvd_safe.or(style_cfg.user_cvd_safe);
    let resolved = ThemeResolver::resolve(ResolveInput {
        org_mdm_locked: style_cfg.org_mdm_locked.as_deref(),
        org_mdm_locked_cvd_safe: style_cfg.org_mdm_locked_cvd_safe,
        org_mdm_locked_auto_hc: style_cfg.org_mdm_locked_auto_hc,
        auto_hc: style_cfg.auto_hc,
        cli_theme,
        env_srx_theme: env_srx_theme.as_deref(),
        user_global: style_cfg.user_global_theme.as_deref(),
        org_mdm_default: style_cfg.org_mdm_default.as_deref(),
        os_prefers_dark: Some(true),
        explicit_cvd_safe,
        ..ResolveInput::default()
    });
    let output_cap = detect_output_capability(no_color, term.as_deref(), colorterm.as_deref());
    let icon_mode = IconMode::resolve(
        ascii_icons,
        term.as_deref(),
        no_color,
        cli_nerd_font || style_cfg.nerd_font_opt_in,
    );
    let requested_font = cli_font_profile.unwrap_or(style_cfg.font_profile.as_str());
    let exe_path = std::env::current_exe().ok();
    let search_dirs = default_sidecar_font_dirs(exe_path.as_deref());
    let font_resolution = resolve_desktop_font_profile(requested_font, &search_dirs);

    CliThemeContext {
        resolved,
        output_cap,
        icon_mode,
        font_resolution,
        legacy_icons_theme_warning: style_cfg.legacy_icons_theme_warning,
        rejected_repo_style_keys: style_cfg.rejected_repo_style_keys,
    }
}

fn theme_telemetry_json(ctx: &CliThemeContext) -> serde_json::Value {
    serde_json::json!({
        "theme_id": ctx.resolved.selection.id.slug(),
        "theme_family": ctx.resolved.family.map(ThemeFamily::slug),
        "theme_source": ctx.resolved.source.as_str(),
        "polarity": ctx.resolved.polarity.as_str(),
        "auto_polarity": ctx.resolved.auto_polarity,
        "capsule_variant": ctx.resolved.capsule_variant.as_str(),
        "alias_resolved_from": ctx.resolved.alias_resolved_from,
        "cvd_safe": ctx.resolved.selection.cvd_safe,
        "output_capability": format!("{:?}", ctx.output_cap),
        "tokens_schema_sha256": TOKENS_SCHEMA_SHA256,
        "font_profile": ctx.font_resolution.requested.as_str(),
        "effective_font_profile": ctx.font_resolution.effective.as_str(),
        "font_fallback_reason": ctx.font_resolution.fallback_reason.map(FontFallbackReason::as_str),
        "verified_sidecar_count": ctx.font_resolution.sidecar_fonts.len(),
        "icon_mode": icon_mode_slug(ctx.icon_mode),
        "deprecated_alias": ctx.resolved.deprecated_alias,
        "legacy_icons_theme_warning": ctx.legacy_icons_theme_warning,
        "fallback_reason": ctx.resolved.fallback_reason,
        "safety_capsule_lock_enforced": true,
        "rejected_repo_style_keys": ctx.rejected_repo_style_keys,
    })
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let Some(command) = cli.command else {
        if let Some(prompt_text) = cli.prompt {
            let trimmed = prompt_text.trim();
            if trimmed == "/usage" {
                let use_json = cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_usage(cli.state_dir, use_json)?;
                return Ok(ExitCode::SUCCESS);
            }
            if trimmed == "/schedule list" {
                let use_json = cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_schedule(antigravity_cli::ScheduleAction::List {
                    state_dir: cli.state_dir,
                    json: use_json,
                })?;
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(rest) = trimmed.strip_prefix("/fork") {
                let sid = rest.trim().to_owned();
                let target_sid = if sid.is_empty() {
                    "active".to_owned()
                } else {
                    sid
                };
                let use_json = cli.output_format.eq_ignore_ascii_case("json");
                antigravity_cli::cmd_fork(target_sid, None, None, cli.state_dir, use_json)?;
                return Ok(ExitCode::SUCCESS);
            }
            let mode = if trimmed.starts_with("/plan") {
                "Plan"
            } else if trimmed.starts_with("/btw") {
                "BtwReadOnly"
            } else {
                "Build"
            };
            let fmt = cli.output_format.to_ascii_lowercase();
            match fmt.as_str() {
                "json" => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "prompt": prompt_text,
                            "mode": mode,
                            "sandbox": cli.sandbox,
                            "add_dirs": cli.add_dirs,
                            "status": "accepted"
                        })
                    );
                }
                "stream-json" => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "prompt_accepted",
                            "mode": mode,
                            "sandbox": cli.sandbox,
                            "chars": prompt_text.len()
                        })
                    );
                }
                _ => {
                    println!(
                        "Accepted prompt (mode={mode}, chars={}, sandbox={}, extra_dirs={}).",
                        prompt_text.len(),
                        cli.sandbox,
                        cli.add_dirs.len()
                    );
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
        if !cli.paths.is_empty() || !cli.diff.is_empty() || cli.wait || cli.add || cli.new_window {
            return open::cmd_open(open::OpenCliArgs {
                paths: cli.paths,
                diff: cli.diff,
                wait: cli.wait,
                add: cli.add,
                new_window: cli.new_window,
                sandbox: cli.sandbox,
                add_dirs: cli.add_dirs,
                output_format: cli.output_format,
                state_dir: cli.state_dir,
                theme: cli.theme,
                font_profile: cli.font_profile,
                cvd_safe: cli.cvd_safe,
            });
        }
        if cli.smoke_render {
            let line = if cli.mini {
                srx_tui::smoke_render_mini_summary()
            } else {
                srx_tui::smoke_render_summary()
            }
            .map_err(|e| e.to_string())?;
            println!("{line}");
            return Ok(ExitCode::SUCCESS);
        }
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            srx_tui::run_interactive(&srx_tui::TuiRunOptions {
                mini: cli.mini,
                theme: cli.theme,
                cvd_safe: cli.cvd_safe,
                ascii_icons: cli.ascii_icons,
                nerd_font: cli.nerd_font,
                font_profile: cli.font_profile,
                state_dir: cli.state_dir,
            })
            .map_err(|e| e.to_string())?;
            return Ok(ExitCode::SUCCESS);
        }
        let _ = Cli::command().print_help();
        println!();
        return Ok(ExitCode::SUCCESS);
    };

    let repo_hint = match &command {
        Commands::Config {
            action: ConfigAction::Show { repo, .. },
        } => repo.as_deref(),
        _ => None,
    };
    let theme_ctx = resolve_cli_theme(
        cli.theme.as_deref(),
        cli.cvd_safe,
        cli.ascii_icons,
        cli.nerd_font,
        cli.font_profile.as_deref(),
        repo_hint,
    );
    match command {
        Commands::Doctor {
            json,
            sarif,
            verify_local,
            state_dir,
        } => {
            if verify_local {
                Ok(cmd_doctor_verify_local(state_dir, json))
            } else {
                cmd_doctor(json, sarif, &theme_ctx)?;
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Daemon { action } => {
            cmd_daemon(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Config { action } => {
            cmd_config(action, &theme_ctx)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Policy { action } => {
            cmd_policy(action, &theme_ctx)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Plan { action } => cmd_plan(action),
        Commands::ShellInit { shell } => {
            print!("{}", shell_init_script(shell));
            Ok(ExitCode::SUCCESS)
        }
        Commands::Surface {
            tui,
            ui,
            web,
            kiosk_tv,
            json,
        } => {
            cmd_surface(tui, ui, web, kiosk_tv, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Worktree { action } => {
            orca_cli::cmd_worktree(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Run { action } => {
            orca_cli::cmd_run(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Task { action } => {
            orca_cli::cmd_task(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Worker { action } => {
            orca_cli::cmd_worker(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Inbox { action } => {
            orca_cli::cmd_inbox(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Gate { action } => {
            orca_cli::cmd_gate(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Session { action } => {
            orca_cli::cmd_session(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Approval { action } => {
            orca_cli::cmd_approval(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Pair { action } => {
            orca_cli::cmd_pair(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Index { action } => workers::cmd_index(action),
        Commands::Verify { action } => workers::cmd_verify(action),
        Commands::Relay { action } => workers::cmd_relay(action),
        Commands::Mcp { action } => mcp::cmd_mcp(action),
        Commands::Audit { action } => {
            audit::cmd_audit(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Bots { action } => Ok(bots::handle_bots_command(action)),
        Commands::Report { action } => {
            report::cmd_report(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Theme { action } => cmd_theme(action, &theme_ctx),
        Commands::Font { action } => cmd_font(action, &theme_ctx),
        Commands::Hyperplan {
            state_dir,
            apply,
            dry_run,
            json,
            epic,
            budget,
            max_rounds,
            council,
            preset,
            topic,
        } => cmd_swarm_slash(
            "/hyperplan",
            state_dir,
            apply,
            dry_run,
            json,
            epic,
            budget,
            max_rounds,
            council,
            preset,
            &topic,
        ),
        Commands::Work {
            state_dir,
            epic,
            verify_cmd,
            budget,
            max_concurrency,
            preset,
            dry_run,
            json,
            topic,
        } => cmd_swarm_work(
            state_dir,
            epic,
            verify_cmd,
            budget,
            max_concurrency,
            preset,
            dry_run,
            json,
            &topic,
        ),
        Commands::Loop {
            state_dir,
            task_key,
            verify,
            max_generations,
            max_attempts,
            budget,
            preset,
            dry_run,
            json,
            topic,
        } => cmd_swarm_loop(
            state_dir,
            task_key,
            verify,
            max_generations,
            max_attempts,
            budget,
            preset,
            dry_run,
            json,
            &topic,
        ),
        Commands::Brainstorm {
            state_dir,
            dry_run,
            json,
            epic,
            budget,
            max_rounds,
            topic,
        } => cmd_swarm_slash(
            "/brainstorm",
            state_dir,
            false,
            dry_run,
            json,
            epic,
            budget,
            max_rounds,
            false,
            None,
            &topic,
        ),
        Commands::Map {
            state_dir,
            dry_run,
            json,
            epic,
            budget,
            max_rounds,
            topic,
        } => cmd_swarm_slash(
            "/map", state_dir, false, dry_run, json, epic, budget, max_rounds, false, None, &topic,
        ),
        Commands::Web { action } => cmd_web(action).map(|()| ExitCode::SUCCESS),
        Commands::Model { action } => Ok(cmd_model(action)),
        Commands::Hub { action } => Ok(hub::cmd_hub(action)),
        Commands::Route { action } => Ok(cmd_route(action)),
        Commands::Llm { action } => Ok(cmd_llm(action)),
        Commands::Bench {
            verify_16gb,
            engine,
            model,
            worker_bin,
            endpoint,
            duration_secs,
            corpus,
            with_cargo_check,
        } => Ok(cmd_bench(
            verify_16gb,
            &engine,
            model,
            worker_bin,
            endpoint,
            duration_secs,
            corpus,
            with_cargo_check,
        )),
        Commands::Research { args } => Ok(cmd_xtask_passthrough("research", &args)),
        Commands::Scout { args } => Ok(cmd_xtask_passthrough("scout", &args)),
        Commands::Acp { state_dir, sandbox } => {
            acp::run_acp_stdio(acp::AcpServerConfig {
                state_dir,
                sandbox: sandbox || cli.sandbox,
                add_dirs: cli.add_dirs,
            })
            .map_err(|e| format!("ACP server failed: {e}"))?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Usage { state_dir, json } => {
            let use_json = json || cli.output_format.eq_ignore_ascii_case("json");
            antigravity_cli::cmd_usage(state_dir, use_json)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Schedule { action } => {
            antigravity_cli::cmd_schedule(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Browser { action } => {
            antigravity_cli::cmd_browser(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Plugin { action } => {
            antigravity_cli::cmd_plugin(action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Fork {
            session_id,
            turn,
            worktree,
            state_dir,
            json,
        } => {
            let use_json = json || cli.output_format.eq_ignore_ascii_case("json");
            antigravity_cli::cmd_fork(session_id, turn, worktree, state_dir, use_json)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_web(action: WebAction) -> Result<(), String> {
    match action {
        WebAction::Serve {
            bind,
            root,
            workspace,
            state_dir,
            relay_urls,
            egress,
            allow_remote,
        } => {
            let egress_tier = parse_egress(&egress)?;
            let workspace_dir = workspace.or_else(|| std::env::current_dir().ok());
            let ws_label = workspace_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_owned());
            let daemon_label = state_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "standalone".to_owned());
            let cfg = srx_web::WebSecurityConfig {
                bind: bind.clone(),
                root_dir: root,
                workspace_dir,
                state_dir,
                relay_urls,
                egress: egress_tier,
                allow_remote,
            };
            srx_web::validate_config(&cfg).map_err(|e| e.to_string())?;
            let server = srx_web::WebServer::bind(cfg).map_err(|e| e.to_string())?;
            let addr = server.local_addr();
            println!(
                "srx-web listening on http://{addr}/ (COOP/COEP, Document CSP connect-src 'self', egress={egress_tier:?}, workspace={ws_label}, daemon={daemon_label})"
            );
            server.serve_forever().map_err(|e| e.to_string())
        }
        WebAction::PairTicket {
            ttl_secs,
            relay_hint,
            json,
        } => {
            let mut auth = srx_web::WebAuthState::new();
            let now = srx_web::system_now_ns();
            let ticket = auth
                .mint_ticket(ttl_secs, relay_hint, now)
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&ticket).map_err(|e| e.to_string())?
                );
            } else {
                println!("host_node_id: {}", auth.host_node_id_hex());
                println!("expires_ns:   {}", ticket.expires_ns);
                println!("surface:      {:?}", ticket.intended_surface);
                println!("max_role:     {:?}", ticket.max_role);
                println!(
                    "ticket_json:  {}",
                    serde_json::to_string(&ticket).map_err(|e| e.to_string())?
                );
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_swarm_slash(
    slash: &str,
    state_dir: Option<PathBuf>,
    apply: bool,
    dry_run: bool,
    json: bool,
    epic: Option<String>,
    budget: Option<u64>,
    max_rounds: Option<u32>,
    council: bool,
    preset: Option<String>,
    topic: &[String],
) -> Result<ExitCode, String> {
    let mut parts = vec![slash.to_owned()];
    if dry_run {
        parts.push("--dry-run".to_owned());
    }
    if json {
        parts.push("--json".to_owned());
    }
    if council {
        parts.push("--council".to_owned());
    }
    if let Some(ref p) = preset {
        parts.push(format!("--preset={p}"));
    }
    if let Some(ref ep) = epic {
        parts.push(format!("--epic={ep}"));
    }
    if let Some(b) = budget {
        parts.push(format!("--budget={b}"));
    }
    if let Some(r) = max_rounds {
        parts.push(format!("--max-rounds={r}"));
    }
    parts.extend(topic.iter().cloned());
    let line = parts.join(" ");
    let env = srx_kit::parse_swarm_slash_command(&line, None)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("unsupported swarm command `{slash}`"))?;

    if let Some(dir) = state_dir {
        if slash == "/map" {
            let req = srx_proto::MapRpcRequest {
                query: env.args.topic.clone(),
                max_depth: 4,
            };
            let resp: srx_proto::MapRpcResponse = client::rpc_call(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::INDEX_RANGE_START,
                &req,
            )?;
            if json {
                let out = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "Map ({}, offline_capable={}, scanned={}): {} node(s)",
                    resp.completeness,
                    resp.offline_capable,
                    resp.total_scanned,
                    resp.nodes.len()
                );
                for node in &resp.nodes {
                    println!("  - {} ({})", node.file_path, node.kind);
                }
            }
            return Ok(ExitCode::SUCCESS);
        }

        let propose_req = srx_proto::PlanProposeRequest {
            topic: env.args.topic.clone(),
            epic: env.args.epic.clone(),
            budget_micro_usd: env.args.budget_micro_usd,
            max_rounds: env.args.max_rounds,
            dry_run: env.args.dry_run,
            council: env.args.council,
            batch: None,
        };
        let propose_resp: srx_proto::PlanProposeResponse = client::rpc_call(
            &dir,
            srx_proto::SocketPlane::Client,
            srx_proto::rpc_kind::PLAN_PROPOSE,
            &propose_req,
        )?;
        if apply && !dry_run {
            if !propose_resp.valid {
                return Err(format!(
                    "proposal failed validation with {} conflict(s)",
                    propose_resp.conflicts.len()
                ));
            }
            let apply_req = srx_proto::PlanProposalApplyRequest {
                batch: propose_resp.batch.clone(),
                declassification: None,
            };
            let apply_resp: srx_proto::PlanProposalApplyResponse = client::rpc_call(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_PROPOSE_APPLY,
                &apply_req,
            )?;
            if json {
                let out = serde_json::to_string_pretty(&serde_json::json!({
                    "proposal": propose_resp,
                    "apply": apply_resp,
                }))
                .map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!("Applied proposal: {apply_resp:?}");
            }
            return Ok(ExitCode::SUCCESS);
        }
        if json {
            let out = serde_json::to_string_pretty(&propose_resp).map_err(|e| e.to_string())?;
            println!("{out}");
        } else {
            println!(
                "Proposal valid={} dry_run={} availability_hold={} entries={}",
                propose_resp.valid,
                propose_resp.dry_run,
                propose_resp.availability_hold,
                propose_resp.batch.entries.len()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    if json {
        let out = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "Dispatched {} (rpc_kind=0x{:04x}, dry_run={}): {}",
            slash, env.rpc_kind, env.args.dry_run, env.args.topic
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn closest_theme_slug(query: &str) -> &'static str {
    let q = query.to_ascii_lowercase();
    ThemeId::ALL
        .iter()
        .map(|id| id.slug())
        .min_by_key(|cand| edit_distance(&q, cand))
        .unwrap_or("sharbh-dark")
}

fn edit_distance(a: &str, b: &str) -> usize {
    let ab: Vec<char> = a.chars().collect();
    let bb: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bb.len()).collect();
    let mut curr = vec![0usize; bb.len() + 1];
    for (i, ca) in ab.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in bb.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        prev.clone_from_slice(&curr);
    }
    prev[bb.len()]
}

#[allow(clippy::too_many_arguments)]
fn cmd_swarm_work(
    state_dir: Option<PathBuf>,
    epic: Option<String>,
    verify_cmd: Option<String>,
    budget: Option<u64>,
    max_concurrency: Option<u8>,
    preset: Option<String>,
    dry_run: bool,
    json: bool,
    topic: &[String],
) -> Result<ExitCode, String> {
    let mut parts = vec!["/work".to_owned()];
    if dry_run {
        parts.push("--dry-run".to_owned());
    }
    if json {
        parts.push("--json".to_owned());
    }
    if let Some(ref ep) = epic {
        parts.push(format!("--epic={ep}"));
    }
    if let Some(ref vc) = verify_cmd {
        parts.push(format!("--verify=\"{vc}\""));
    }
    if let Some(b) = budget {
        parts.push(format!("--budget={b}"));
    }
    if let Some(ref p) = preset {
        parts.push(format!("--preset={p}"));
    }
    parts.extend(topic.iter().cloned());
    let env = srx_kit::parse_swarm_slash_command(&parts.join(" "), None)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "unsupported /work command".to_owned())?;

    if let Some(dir) = state_dir {
        let epic_key = env
            .args
            .epic
            .clone()
            .unwrap_or_else(|| "e-default".to_owned());
        let req = srx_proto::WorkDispatchRequest {
            manifest: srx_proto::WorkDispatchManifest {
                epic_key,
                tasks: vec![srx_proto::WorkTaskSpec {
                    key: "t-work".to_owned(),
                    depends_on: Vec::new(),
                    owned_globs: Vec::new(),
                    verify_cmd: env
                        .args
                        .verify_cmd
                        .clone()
                        .unwrap_or_else(|| "cargo test".to_owned()),
                }],
                max_concurrency: max_concurrency.unwrap_or(1),
                budget_micro_usd: env.args.budget_micro_usd.unwrap_or(500_000),
            },
            dry_run: env.args.dry_run,
            preset: env.args.preset.clone(),
        };
        let resp: srx_proto::WorkDispatchResponse = client::rpc_call(
            &dir,
            srx_proto::SocketPlane::Client,
            srx_proto::rpc_kind::SWARM_WORK_DISPATCH,
            &req,
        )?;
        if json {
            let out = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
            println!("{out}");
        } else {
            println!(
                "Work valid={} dry_run={} cap={} waves={} tasks={}/{}",
                resp.valid,
                resp.dry_run,
                resp.concurrency_cap,
                resp.waves.len(),
                resp.task_results.iter().filter(|r| r.passed).count(),
                resp.task_results.len()
            );
        }
        return Ok(if resp.valid {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    if json {
        let out = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "Dispatch envelope: cmd={:?} rpc={:#06x} epic={:?} preset={:?}",
            env.command, env.rpc_kind, env.args.epic, env.args.preset
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_swarm_loop(
    state_dir: Option<PathBuf>,
    task_key: Option<String>,
    verify: Option<String>,
    max_generations: Option<u32>,
    max_attempts: Option<u32>,
    budget: Option<u64>,
    preset: Option<String>,
    dry_run: bool,
    json: bool,
    topic: &[String],
) -> Result<ExitCode, String> {
    let mut parts = vec!["/loop".to_owned()];
    if dry_run {
        parts.push("--dry-run".to_owned());
    }
    if json {
        parts.push("--json".to_owned());
    }
    if let Some(ref vc) = verify {
        parts.push(format!("--verify=\"{vc}\""));
    }
    if let Some(b) = budget {
        parts.push(format!("--budget={b}"));
    }
    if let Some(ref p) = preset {
        parts.push(format!("--preset={p}"));
    }
    parts.extend(topic.iter().cloned());
    let env = srx_kit::parse_swarm_slash_command(&parts.join(" "), None)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "unsupported /loop command".to_owned())?;

    if let Some(dir) = state_dir {
        let req = srx_proto::LoopStartRequest {
            task_key: task_key.unwrap_or_else(|| "t-loop".to_owned()),
            config: srx_proto::LoopConfigDto {
                verify_cmd: env.args.verify_cmd.clone().unwrap_or_default(),
                max_generations: max_generations.unwrap_or(10),
                max_attempts_per_generation: max_attempts.unwrap_or(3),
                max_stalls: 3,
                task_usd_cap_micros: env.args.budget_micro_usd.unwrap_or(500_000),
            },
            dry_run: env.args.dry_run,
            preset: env.args.preset.clone(),
        };
        let resp: srx_proto::LoopStartResponse = client::rpc_call(
            &dir,
            srx_proto::SocketPlane::Client,
            srx_proto::rpc_kind::SWARM_LOOP_START,
            &req,
        )?;
        if json {
            let out = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
            println!("{out}");
        } else {
            println!(
                "Loop accepted={} status={} converged={} ticks={} gen={} max_gen={} attempts={}",
                resp.accepted,
                resp.status,
                resp.converged,
                resp.ticks_executed,
                resp.generation,
                resp.max_generations,
                resp.max_attempts_per_generation
            );
        }
        return Ok(if resp.accepted {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    if json {
        let out = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        println!(
            "Dispatch envelope: cmd={:?} rpc={:#06x} verify={:?} preset={:?}",
            env.command, env.rpc_kind, env.args.verify_cmd, env.args.preset
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_theme(action: ThemeAction, ctx: &CliThemeContext) -> Result<ExitCode, String> {
    match action {
        ThemeAction::List { json } => {
            if json {
                let families: Vec<_> = ThemeFamily::ALL
                    .iter()
                    .map(|f| {
                        serde_json::json!({
                            "family": f.slug(),
                            "dark": f.dark_theme().slug(),
                            "light": f.light_theme().slug(),
                        })
                    })
                    .collect();
                let doc = serde_json::json!({
                    "families": families,
                    "hc_baselines": ["hc-dark", "hc-light"],
                    "theme_count": ThemeId::ALL.len(),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else {
                println!("Sharbh Trinity Theme Families (10 symmetric + 2 HC baselines = 22):");
                for fam in ThemeFamily::ALL {
                    println!(
                        "  {:8}  dark={:<14}  light={}",
                        fam.slug(),
                        fam.dark_theme().slug(),
                        fam.light_theme().slug()
                    );
                }
                println!("  hc        dark=hc-dark         light=hc-light");
            }
            Ok(ExitCode::SUCCESS)
        }
        ThemeAction::Current { json } => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&theme_telemetry_json(ctx))
                        .map_err(|e| e.to_string())?
                );
            } else {
                println!("Active theme: {}", ctx.resolved.selection.id.slug());
                println!("  source:      {}", ctx.resolved.source.as_str());
                println!("  polarity:    {}", ctx.resolved.polarity.as_str());
                println!("  cvd_safe:    {}", ctx.resolved.selection.cvd_safe);
                println!("  capsule:     {}", ctx.resolved.capsule_variant.as_str());
                println!("  capability:  {:?}", ctx.output_cap);
            }
            Ok(ExitCode::SUCCESS)
        }
        ThemeAction::Preview { slug } => {
            let (id_opt, is_dep, _is_cvd, _is_auto, alias) =
                ThemeResolver::parse_slug_detailed(&slug, true);
            let Some(id) = id_opt else {
                let suggestion = closest_theme_slug(&slug);
                return Err(format!(
                    "Unknown theme slug '{slug}'. Did you mean '{suggestion}'?"
                ));
            };
            let spec = spec_for(id, ctx.resolved.selection.cvd_safe);
            let cap = ctx.output_cap;
            println!(
                "Theme Preview: {} (polarity={}, capsule={})",
                id.slug(),
                id.polarity().as_str(),
                id.capsule_variant().as_str()
            );
            if is_dep {
                println!("Note: '{slug}' is a deprecated alias for '{}'.", id.slug());
            } else if let Some(target) = alias {
                println!("Alias: '{slug}' -> '{target}'.");
            }
            println!("Output fidelity: {cap:?}");
            let reset = if cap == OutputCapability::NoColor {
                ""
            } else {
                "\x1b[0m"
            };
            let swatches = [
                ("pass", spec.ansi().role_pass, spec.chrome().status_pass),
                ("warn", spec.ansi().role_warn, spec.chrome().status_warn),
                ("fail", spec.ansi().role_fail, spec.chrome().status_fail),
                ("info", spec.ansi().role_info, spec.chrome().status_info),
            ];
            print!("Swatches:");
            for (name, role, rgb) in swatches {
                let idx256 = spec.ansi().palette256_indices[role.max(0) as usize];
                let seq = if cap == OutputCapability::NoColor {
                    String::new()
                } else {
                    format_ansi_fg(AnsiTokens::project_role(role, rgb, idx256, cap))
                };
                print!(" {seq}[{name}]{reset}");
            }
            println!();
            let kw = if cap == OutputCapability::NoColor {
                String::new()
            } else {
                format_ansi_fg(AnsiTokens::project_role(
                    spec.ansi().role_accent,
                    spec.syntax().keyword,
                    spec.ansi().palette256_indices[spec.ansi().role_accent.max(0) as usize],
                    cap,
                ))
            };
            let ty = if cap == OutputCapability::NoColor {
                String::new()
            } else {
                format_ansi_fg(AnsiTokens::project_role(
                    spec.ansi().role_warn,
                    spec.syntax().type_name,
                    spec.ansi().palette256_indices[spec.ansi().role_warn.max(0) as usize],
                    cap,
                ))
            };
            let fn_c = if cap == OutputCapability::NoColor {
                String::new()
            } else {
                format_ansi_fg(AnsiTokens::project_role(
                    spec.ansi().role_info,
                    spec.syntax().function,
                    spec.ansi().palette256_indices[spec.ansi().role_info.max(0) as usize],
                    cap,
                ))
            };
            let st = if cap == OutputCapability::NoColor {
                String::new()
            } else {
                format_ansi_fg(AnsiTokens::project_role(
                    spec.ansi().role_pass,
                    spec.syntax().string,
                    spec.ansi().palette256_indices[spec.ansi().role_pass.max(0) as usize],
                    cap,
                ))
            };
            println!("Shulni (.sn) specimen:");
            println!(
                "  {kw}fn{reset} {fn_c}seal_wing{reset}(wing: {ty}WingId{reset}) -> {ty}Receipt{reset} {{"
            );
            println!("    {kw}let{reset} label = {st}\"sharbh-trinity\"{reset};");
            println!("    {fn_c}verify_capsule{reset}(wing, label)");
            println!("  }}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_font(action: FontAction, theme_ctx: &CliThemeContext) -> Result<ExitCode, String> {
    let exe_path = std::env::current_exe().ok();
    let default_dirs = default_sidecar_font_dirs(exe_path.as_deref());
    let install_dir = user_font_install_dir();

    match action {
        FontAction::Status { json, profile, dir } => {
            let requested = profile
                .as_deref()
                .unwrap_or(theme_ctx.font_resolution.requested.as_str());
            let effective_slug =
                if profile.is_none() && dir.is_none() && requested == "system-native" {
                    "sharbh-nf"
                } else {
                    requested
                };
            let dirs = dir.map_or(default_dirs, |d| vec![d]);
            let resolved = resolve_desktop_font_profile(effective_slug, &dirs);
            let glyph_audit = srx_tui::verify_nerd_font_glyph_palette();

            if json {
                let doc = serde_json::json!({
                    "requested_profile": resolved.requested.as_str(),
                    "effective_profile": resolved.effective.as_str(),
                    "ui_family": resolved.ui_family,
                    "mono_family": resolved.mono_family,
                    "verified_sidecar_count": resolved.sidecar_fonts.len(),
                    "fallback_reason": resolved.fallback_reason.map(FontFallbackReason::as_str),
                    "icon_mode": icon_mode_slug(theme_ctx.icon_mode),
                    "install_dir": install_dir.as_ref().map(|p| p.display().to_string()),
                    "glyph_audit": {
                        "ok": glyph_audit.is_ok(),
                        "total_specs": glyph_audit.total_specs,
                        "unique_pua_count": glyph_audit.unique_pua_count,
                        "pua_range": format!("U+{:04X}..=U+{:04X}", glyph_audit.pua_start, glyph_audit.pua_end),
                        "issues": glyph_audit.issues,
                    },
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else {
                println!("Sharbh Font Status (VER-SURF-64, 0 B embedded):");
                println!("  requested_profile:  {}", resolved.requested.as_str());
                println!("  effective_profile:  {}", resolved.effective.as_str());
                println!("  ui_family:          {}", resolved.ui_family);
                println!("  mono_family:        {}", resolved.mono_family);
                println!("  verified_sidecars:  {}", resolved.sidecar_fonts.len());
                if let Some(reason) = resolved.fallback_reason {
                    println!("  fallback_reason:    {}", reason.as_str());
                }
                println!(
                    "  icon_mode:          {}",
                    icon_mode_slug(theme_ctx.icon_mode)
                );
                println!(
                    "  tui_pua_palette:    {}/{} unique (U+{:04X}..=U+{:04X})",
                    glyph_audit.unique_pua_count,
                    glyph_audit.total_specs,
                    glyph_audit.pua_start,
                    glyph_audit.pua_end
                );
                if let Some(p) = &install_dir {
                    println!("  install_dir:        {}", p.display());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        FontAction::Check { profile, dir, json } => {
            let slug = profile.as_deref().unwrap_or("sharbh-nf");
            let dirs = dir.map_or(default_dirs, |d| vec![d]);
            let resolved = resolve_desktop_font_profile(slug, &dirs);
            let ok = resolved.fallback_reason.is_none()
                && (resolved.effective == srx_kit::DesktopFontProfile::SystemNative
                    || !resolved.sidecar_fonts.is_empty());

            if json {
                let doc = serde_json::json!({
                    "ok": ok,
                    "requested_profile": resolved.requested.as_str(),
                    "effective_profile": resolved.effective.as_str(),
                    "verified_sidecar_count": resolved.sidecar_fonts.len(),
                    "fallback_reason": resolved.fallback_reason.map(FontFallbackReason::as_str),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else if ok {
                println!(
                    "OK: profile={} verified={} sidecar font(s) (VER-SURF-64).",
                    resolved.effective.as_str(),
                    resolved.sidecar_fonts.len()
                );
            } else {
                let reason = resolved
                    .fallback_reason
                    .map_or("unknown", FontFallbackReason::as_str);
                eprintln!(
                    "FAIL: profile={} verification failed (reason={reason}).",
                    resolved.requested.as_str()
                );
            }
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        FontAction::Preview { all_modes } => {
            let reg = DefaultIconRegistry::new();
            let sample_ids = [
                "sharbh-mark",
                "status-pass",
                "status-warn",
                "status-fail",
                "git-branch",
            ];
            println!(
                "Sharbh Font Specimen (profile={}, effective={}, icon_mode={}):",
                theme_ctx.font_resolution.requested.as_str(),
                theme_ctx.font_resolution.effective.as_str(),
                icon_mode_slug(theme_ctx.icon_mode)
            );
            println!(
                "  Normal UI Sans:  Sharbh Nerd Font (Regular / Bold / Italic / BoldItalic, 49 kern pairs)"
            );
            println!(
                "  Mono Ligatures:  => -> <- <-> === != == <= >= :: |> <| && || ..= .. // /* */"
            );
            println!("  Greek & Math:    ΑΒΓΔΩ αβγδλψ · ∀∂∃∅∇∈∉∑∏√∞≈≠≡≤≥⊂⊆⊕⊢⊥⊨");
            println!("  Devanagari:      शरभ · शूलिनी · प्रत्यङ्गिरा · ॐ · ०१२३४५६७८९ । ॥");
            println!("  Sanskrit IAST:   Śarabheśvara · Śūlinī · Pratyaṅgirā · Ṛgveda");
            if all_modes {
                for (label, mode) in [
                    ("ASCII", IconMode::AsciiOnly),
                    ("BMP", IconMode::BmpUnicode),
                    ("NerdFont", IconMode::NerdFontOptIn),
                ] {
                    let row: Vec<String> = sample_ids
                        .iter()
                        .map(|id| format!("{} {id}", reg.text_symbol(id, mode)))
                        .collect();
                    println!("  {label:<10} {}", row.join("  |  "));
                }
            } else {
                let row: Vec<String> = sample_ids
                    .iter()
                    .map(|id| format!("{} {id}", reg.text_symbol(id, theme_ctx.icon_mode)))
                    .collect();
                println!("  Icons:           {}", row.join("  |  "));
            }
            Ok(ExitCode::SUCCESS)
        }
        FontAction::Install { from, to } => cmd_font_install(from, to),
        FontAction::Specimen { out } => cmd_font_specimen(out),
    }
}

fn verify_install_source_dir(src: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    const MAX_FONT_MANIFEST_BYTES: u64 = 64 * 1024;
    const MAX_FONT_FILE_BYTES: u64 = 16 * 1024 * 1024;
    let src_meta = std::fs::symlink_metadata(src)
        .map_err(|e| format!("Font source directory unavailable ({}): {e}", src.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
        return Err(format!(
            "Font source directory '{}' must be a regular non-symlink directory",
            src.display()
        ));
    }
    let manifest_path = src.join("MANIFEST.toml");
    let manifest_hashes = match std::fs::symlink_metadata(&manifest_path) {
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => {
            let txt = read_capped_utf8(&manifest_path, MAX_FONT_MANIFEST_BYTES)
                .ok_or_else(|| "MANIFEST.toml exceeds cap or is not valid UTF-8".to_owned())?;
            Some(parse_manifest_hashes(&txt))
        }
        Ok(_) => {
            return Err(format!(
                "MANIFEST.toml '{}' must be a regular non-symlink file",
                manifest_path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Failed stating MANIFEST.toml: {e}")),
    };
    let mut verified = Vec::with_capacity(SHARBH_NF_EXPECTED_FILES.len());
    for &file in SHARBH_NF_EXPECTED_FILES {
        let path = src.join(file);
        let bytes = read_capped_bytes(&path, MAX_FONT_FILE_BYTES)?;
        audit_ttf_cleanroom(&bytes)
            .map_err(|e| format!("VER-SURF-64 audit failed for {file}: {e}"))?;
        if let Some(ref hashes) = manifest_hashes
            && let Some(expected_sha) = hashes.get(file)
        {
            let actual = kit_sha256_hex(&bytes);
            if &actual != expected_sha {
                return Err(format!(
                    "SHA-256 digest mismatch for {file} (expected {expected_sha}, got {actual})"
                ));
            }
        }
        verified.push((file.to_owned(), path));
    }
    Ok(verified)
}

fn cmd_font_install(from: Option<PathBuf>, to: Option<PathBuf>) -> Result<ExitCode, String> {
    let local_dist = PathBuf::from("dist/fonts");
    let has_local_dist = SHARBH_NF_EXPECTED_FILES
        .iter()
        .all(|f| local_dist.join(f).is_file());

    let src_opt = from.or_else(|| has_local_dist.then_some(local_dist));
    if let Some(src) = src_opt {
        let verified = verify_install_source_dir(&src)?;
        let dst = to.or_else(user_font_install_dir).ok_or_else(|| {
            "Could not determine user font install directory; pass --to <dir>.".to_owned()
        })?;
        match std::fs::symlink_metadata(&dst) {
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
                return Err(format!(
                    "Font install directory '{}' must be a regular non-symlink directory",
                    dst.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Failed stating font install directory '{}': {e}",
                    dst.display()
                ));
            }
        }
        std::fs::create_dir_all(&dst)
            .map_err(|e| format!("Failed creating {}: {e}", dst.display()))?;
        for (file, src_path) in &verified {
            let dest_path = dst.join(file);
            if let Ok(m) = std::fs::symlink_metadata(&dest_path)
                && (m.file_type().is_symlink() || !m.file_type().is_file())
            {
                return Err(format!(
                    "Refusing to overwrite symlink or non-regular file '{}'",
                    dest_path.display()
                ));
            }
            std::fs::copy(src_path, dest_path)
                .map_err(|e| format!("Failed copying {file}: {e}"))?;
        }
        let manifest_src = src.join("MANIFEST.toml");
        if manifest_src.is_file() {
            let manifest_dst = dst.join("MANIFEST.toml");
            if let Ok(m) = std::fs::symlink_metadata(&manifest_dst)
                && (m.file_type().is_symlink() || !m.file_type().is_file())
            {
                return Err(format!(
                    "Refusing to overwrite symlink or non-regular file '{}'",
                    manifest_dst.display()
                ));
            }
            let _ = std::fs::copy(&manifest_src, manifest_dst);
        }
        println!(
            "Installed {} verified MIT fonts to {}.",
            verified.len(),
            dst.display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    if Path::new("crates/srx-font/Cargo.toml").is_file() {
        let mut cmd = std::process::Command::new("cargo");
        cmd.env("SRX_NO_PREBUILT", "1").args(["xtask", "font"]);
        if let Some(dst) = &to {
            cmd.arg("build");
            let status = cmd
                .status()
                .map_err(|e| format!("Failed invoking cargo xtask font build: {e}"))?;
            if !status.success() {
                return Ok(ExitCode::FAILURE);
            }
            return cmd_font_install(Some(PathBuf::from("dist/fonts")), Some(dst.clone()));
        }
        cmd.arg("install");
        let status = cmd
            .status()
            .map_err(|e| format!("Failed invoking cargo xtask font install: {e}"))?;
        return Ok(if status.success() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    Err(
        "No verified Sharbh font directory found. Pass --from <dir> or run inside the Sharbh repo."
            .to_owned(),
    )
}

fn cmd_font_specimen(out: Option<PathBuf>) -> Result<ExitCode, String> {
    if Path::new("crates/srx-font/Cargo.toml").is_file() {
        let mut cmd = std::process::Command::new("cargo");
        cmd.env("SRX_NO_PREBUILT", "1")
            .args(["xtask", "font", "specimen"]);
        if let Some(target) = &out {
            cmd.arg("--out").arg(target);
        }
        let status = cmd
            .status()
            .map_err(|e| format!("Failed invoking cargo xtask font specimen: {e}"))?;
        return Ok(if status.success() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let local = PathBuf::from("dist/fonts/specimen.html");
    if local.is_file() {
        println!("{}", local.display());
        return Ok(ExitCode::SUCCESS);
    }
    Err(
        "No specimen.html found. Run inside the Sharbh repo to generate dist/fonts/specimen.html."
            .to_owned(),
    )
}

fn cmd_doctor(json: bool, sarif: bool, theme_ctx: &CliThemeContext) -> Result<(), String> {
    let report = run_doctor_probes();
    if sarif {
        let mut results = Vec::new();
        if !report.can_enforce_airgap_alone {
            results.push(serde_json::json!({
                "ruleId": "SRX-DOCTOR-AIRGAP",
                "level": "note",
                "message": { "text": "Host backend uses BestEffort egress enforcement without a microVM." }
            }));
        }
        if !report.cedar_schema_valid {
            results.push(serde_json::json!({
                "ruleId": "SRX-DOCTOR-CEDAR",
                "level": "error",
                "message": { "text": "Embedded Cedar schema failed validation." }
            }));
        }
        let doc = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "srx", "version": env!("CARGO_PKG_VERSION") } },
                "results": results
            }]
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if json {
        let mut doc = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("theme".to_owned(), theme_telemetry_json(theme_ctx));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "Sharbh Doctor v{} ({}-{})",
        env!("CARGO_PKG_VERSION"),
        report.os,
        report.arch
    );
    println!("  backend:            {}", report.backend_id);
    println!("  recommended_tier:   {:?}", report.recommended_tier);
    println!("  egress_enforcement: {:?}", report.egress_enforcement);
    println!("  airgap_alone:       {}", report.can_enforce_airgap_alone);
    println!("  cedar_schema_valid: {}", report.cedar_schema_valid);
    println!(
        "  theme:              {}",
        theme_ctx.resolved.selection.id.slug()
    );
    println!(
        "  cvd_safe:           {}",
        theme_ctx.resolved.selection.cvd_safe
    );
    println!("  output_capability:  {:?}", theme_ctx.output_cap);
    println!("  tokens_sha256:      {}", TOKENS_SCHEMA_SHA256);
    println!(
        "  font_profile:       {}",
        theme_ctx.font_resolution.requested.as_str()
    );
    println!(
        "  effective_font:     {}",
        theme_ctx.font_resolution.effective.as_str()
    );
    match theme_ctx.font_resolution.fallback_reason {
        None => println!(
            "  font_sidecars:      {} verified",
            theme_ctx.font_resolution.sidecar_fonts.len()
        ),
        Some(reason) => println!(
            "  font_sidecars:      {} verified (fallback: {})",
            theme_ctx.font_resolution.sidecar_fonts.len(),
            reason.as_str()
        ),
    }
    println!(
        "  icon_mode:          {}",
        icon_mode_slug(theme_ctx.icon_mode)
    );
    println!("  safety_lock:        true");
    if theme_ctx.resolved.deprecated_alias {
        println!(
            "  warn:               deprecated theme alias used (prefer {})",
            theme_ctx.resolved.selection.id.slug()
        );
    }
    if theme_ctx.legacy_icons_theme_warning {
        println!("  warn:               legacy [icons].theme used (move to [theme].theme)");
    }
    if let Some(reason) = theme_ctx.resolved.fallback_reason {
        println!("  fallback_reason:    {reason}");
    }
    if !theme_ctx.rejected_repo_style_keys.is_empty() {
        println!(
            "  rejected_repo_keys: {}",
            theme_ctx.rejected_repo_style_keys.join(", ")
        );
    }
    for note in &report.notes {
        println!("  note: {note}");
    }
    Ok(())
}

fn cmd_daemon(action: DaemonAction) -> Result<(), String> {
    match action {
        DaemonAction::Start {
            state_dir,
            workspace,
            dry_run,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let ws = workspace
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            if dry_run {
                let out = serde_json::json!({
                    "action": "start",
                    "state_dir": dir.display().to_string(),
                    "command": format!("srxd --state-dir {}", dir.display()),
                });
                return print_or_json(
                    &out,
                    json,
                    &format!("Start daemon: srxd --state-dir {}", dir.display()),
                );
            }
            let sock = client::ensure_daemon_running(&dir, &ws)?;
            let out = serde_json::json!({
                "action": "start",
                "running": true,
                "state_dir": dir.display().to_string(),
                "client_sock": sock.display().to_string(),
            });
            print_or_json(&out, json, &format!("srxd running at {}", sock.display()))
        }
        DaemonAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let live: Result<serde_json::Value, String> =
                client::rpc_call_empty(&dir, srx_proto::SocketPlane::Client, srx_proto::CMD_PING);
            match live {
                Ok(status) => {
                    let out = serde_json::json!({
                        "action": "status",
                        "running": true,
                        "state_dir": dir.display().to_string(),
                        "status": status,
                    });
                    print_or_json(
                        &out,
                        json,
                        &format!("srxd running (state_dir={})", dir.display()),
                    )
                }
                Err(_) => {
                    let exists = dir.join("srxd.lock").exists();
                    let out = serde_json::json!({
                        "action": "status",
                        "running": false,
                        "state_dir": dir.display().to_string(),
                        "lock_present": exists,
                    });
                    print_or_json(
                        &out,
                        json,
                        &format!(
                            "srxd stopped (state_dir={}, lock_present={exists})",
                            dir.display()
                        ),
                    )
                }
            }
        }
        DaemonAction::Stop { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: serde_json::Value = client::rpc_call_empty(
                &dir,
                srx_proto::SocketPlane::Admin,
                srx_proto::CMD_SHUTDOWN,
            )?;
            print_or_json(
                &resp,
                json,
                &format!("srxd shutdown sent to {}", dir.join("admin.sock").display()),
            )
        }
    }
}

fn cmd_config(action: ConfigAction, theme_ctx: &CliThemeContext) -> Result<(), String> {
    match action {
        ConfigAction::Show {
            defaults: _,
            repo: _,
            json,
        } => {
            let resolved = DefaultConfigResolver
                .resolve(None, None, None, None, false)
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resolved).map_err(|e| e.to_string())?
                );
            } else {
                println!("autonomy: {:?}", resolved.autonomy);
                println!("sandbox:  {:?}", resolved.sandbox);
                println!("egress:   {:?}", resolved.egress);
                println!("theme:    {}", theme_ctx.resolved.selection.id.slug());
                println!("cvd_safe: {}", theme_ctx.resolved.selection.cvd_safe);
                println!("output:   {:?}", theme_ctx.output_cap);
                println!("tokens:   {TOKENS_SCHEMA_SHA256}");
                if !theme_ctx.rejected_repo_style_keys.is_empty() {
                    println!(
                        "rejected_repo_keys: {}",
                        theme_ctx.rejected_repo_style_keys.join(", ")
                    );
                }
            }
            Ok(())
        }
    }
}

fn cmd_policy(action: PolicyAction, theme_ctx: &CliThemeContext) -> Result<(), String> {
    let engine = CedarPolicyEngine::new([0u8; 32]).map_err(|e| e.to_string())?;
    let icons = DefaultIconRegistry::new();
    match action {
        PolicyAction::Test {
            action,
            principal,
            tainted,
            protected_path,
            autonomy,
            sandbox,
            egress,
            json,
        } => {
            let req = PolicyRequest {
                principal_type: principal,
                principal_id: "cli-probe".to_owned(),
                action,
                resource_type: if protected_path {
                    "File".to_owned()
                } else {
                    "Repo".to_owned()
                },
                resource_id: if protected_path {
                    ".git/config".to_owned()
                } else {
                    "workspace".to_owned()
                },
                context: PolicyContext {
                    session_id: SessionId([0u8; 16]),
                    agent_mode: AgentMode::Build,
                    autonomy_mode: parse_autonomy(&autonomy)?,
                    sandbox_tier: parse_sandbox(&sandbox)?,
                    egress_tier: parse_egress(&egress)?,
                    tainted_by_untrusted_read: tainted,
                    action_consumes_tainted_input: tainted,
                    target_is_pinned_llm_provider: false,
                    source_trust_rank: if tainted {
                        TrustRank::UntrustedExternal
                    } else {
                        TrustRank::ToolOutput
                    },
                    action_risk: ActionRisk::LocalStateWrite,
                    human_approved: false,
                    hardware_biometric_verified: false,
                    voice_confirmed: false,
                    has_verified_tier3_override: false,
                    pinned_allowlist_match: false,
                    room_shared: false,
                    scrubbed_clean: true,
                    surface_kind: SurfaceKind::Cli,
                    peer_role: "Operator".to_owned(),
                    peer_verified: true,
                    peer_revoked: false,
                    target_url_scheme: None,
                    target_url_host: None,
                    target_url_path: None,
                    expected_source_digest: None,
                    declassification: None,
                },
            };
            let decision = engine.evaluate(&req, 0).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&decision).map_err(|e| e.to_string())?
                );
            } else {
                let spec = theme_ctx.resolved.spec;
                let fail_color = AnsiTokens::project_role(
                    spec.ansi().role_fail,
                    spec.chrome().status_fail,
                    spec.ansi().palette256_indices[spec.ansi().role_fail.max(0) as usize],
                    theme_ctx.output_cap,
                );
                let pass_color = AnsiTokens::project_role(
                    spec.ansi().role_pass,
                    spec.chrome().status_pass,
                    spec.ansi().palette256_indices[spec.ansi().role_pass.max(0) as usize],
                    theme_ctx.output_cap,
                );
                let (marker, glyph, color) =
                    if matches!(decision.verdict, srx_policy::PolicyVerdict::Forbid { .. }) {
                        (
                            "BLOCKED",
                            icons.text_symbol("verify-fail", theme_ctx.icon_mode),
                            fail_color,
                        )
                    } else if tainted {
                        (
                            "TAINTED",
                            icons.text_symbol("context-tainted", theme_ctx.icon_mode),
                            fail_color,
                        )
                    } else {
                        (
                            "PERMIT",
                            icons.text_symbol("verify-pass", theme_ctx.icon_mode),
                            pass_color,
                        )
                    };
                println!(
                    "{}",
                    format_safety_capsule_line(
                        marker,
                        glyph,
                        &format!("verdict: {:?}", decision.verdict),
                        color,
                        theme_ctx.output_cap,
                    )
                );
                println!(
                    "determining_policy_ids: {:?}",
                    decision.determining_policy_ids
                );
            }
            Ok(())
        }
        PolicyAction::Explain { action, json } => {
            let card = LocalSandboxProvider::explain_block(
                &format!("Action '{action}' is gated by Cedar policy."),
                "Baseline invariants deny unsafe operations without explicit receipts.",
                "Run 'srx policy test <action> --json' or request a scoped operator receipt.",
            );
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&card).map_err(|e| e.to_string())?
                );
            } else {
                let spec = theme_ctx.resolved.spec;
                let fail_color = AnsiTokens::project_role(
                    spec.ansi().role_fail,
                    spec.chrome().status_fail,
                    spec.ansi().palette256_indices[spec.ansi().role_fail.max(0) as usize],
                    theme_ctx.output_cap,
                );
                let glyph = icons.text_symbol("verify-fail", theme_ctx.icon_mode);
                println!(
                    "{}\n{}\n{}",
                    format_safety_capsule_line(
                        "BLOCKED",
                        glyph,
                        &card.summary,
                        fail_color,
                        theme_ctx.output_cap,
                    ),
                    card.reason,
                    card.remediation
                );
            }
            Ok(())
        }
    }
}

struct PlanLockGuard<'a> {
    locker: &'a AdvisoryFileLock,
    path: String,
}

impl Drop for PlanLockGuard<'_> {
    fn drop(&mut self) {
        let _ = self.locker.unlock(&self.path);
    }
}

fn cmd_plan(action: PlanAction) -> Result<ExitCode, String> {
    let json = matches!(
        action,
        PlanAction::List { json: true, .. }
            | PlanAction::Create { json: true, .. }
            | PlanAction::Status { json: true, .. }
            | PlanAction::Dep {
                action: PlanDepAction::Add { json: true, .. }
                    | PlanDepAction::Remove { json: true, .. }
            }
            | PlanAction::Check { json: true, .. }
            | PlanAction::Sync { json: true, .. }
    );
    match cmd_plan_inner(action) {
        Ok(code) => Ok(code),
        Err(msg) if json => {
            let out = serde_json::json!({
                "ok": false,
                "error": msg,
                "diagnostics": [],
            });
            print_or_json(&out, true, "")?;
            Ok(ExitCode::FAILURE)
        }
        Err(msg) => Err(msg),
    }
}

fn cmd_plan_inner(action: PlanAction) -> Result<ExitCode, String> {
    match action {
        PlanAction::List {
            repo,
            state_dir,
            json,
        } => {
            if let Some(dir) = state_dir {
                let resp: srx_proto::PlanListResponse = client::rpc_call_empty_structured(
                    &dir,
                    srx_proto::SocketPlane::Client,
                    srx_proto::rpc_kind::PLAN_LIST,
                )
                .map_err(|e| e.message)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    for item in &resp.items {
                        println!(
                            "{} [{}] {} ({})",
                            item.key, item.status, item.title, item.priority
                        );
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }
            let root = ConfinedDir::open(&repo).map_err(|e| e.to_string())?;
            let (items, diagnostics) = load_plan_workspace(&root)?;
            if !diagnostics.is_empty() {
                if json {
                    let out = serde_json::json!({
                        "ok": false,
                        "item_count": items.len(),
                        "diagnostics": diagnostics,
                    });
                    print_or_json(&out, true, "")?;
                } else {
                    print_plan_diagnostics(&diagnostics);
                }
                return Ok(ExitCode::FAILURE);
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                );
            } else {
                for item in &items {
                    println!("{} {:?} {}", item.key, item.git_status, item.title);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Create {
            key,
            title,
            kind,
            status,
            priority,
            epic,
            depends_on,
            labels,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let op = srx_proto::PlanMutationOp::CreateTask {
                key,
                title: title.join(" "),
                kind,
                status,
                priority,
                epic,
                depends_on,
                labels,
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "created {} [{}] {}",
                    resp.item.key, resp.item.status, resp.item.title
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Status {
            key,
            status,
            expected_blake3,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let op = srx_proto::PlanMutationOp::SetStatus {
                key,
                status,
                expected_blake3_hex: expected_blake3,
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!("updated {} -> {}", resp.item.key, resp.item.status);
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Dep { action: dep_action } => {
            let (op, dir, json, verb) = match dep_action {
                PlanDepAction::Add {
                    key,
                    blocker_key,
                    state_dir,
                    expected_blake3,
                    json,
                } => (
                    srx_proto::PlanMutationOp::AddDep {
                        key,
                        blocker_key,
                        expected_blake3_hex: expected_blake3,
                    },
                    state_dir.unwrap_or_else(default_state_dir),
                    json,
                    "added",
                ),
                PlanDepAction::Remove {
                    key,
                    blocker_key,
                    state_dir,
                    expected_blake3,
                    json,
                } => (
                    srx_proto::PlanMutationOp::RemoveDep {
                        key,
                        blocker_key,
                        expected_blake3_hex: expected_blake3,
                    },
                    state_dir.unwrap_or_else(default_state_dir),
                    json,
                    "removed",
                ),
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{verb} dependency on {} (deps={})",
                    resp.item.key,
                    resp.item.depends_on.join(",")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Show {
            key,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: srx_proto::PlanGetResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_GET,
                &srx_proto::PlanGetRequest { key },
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{} [{}] ({}) {}",
                    resp.item.key, resp.item.status, resp.item.priority, resp.item.title
                );
                if !resp.body_markdown.is_empty() {
                    println!("{}", resp.body_markdown);
                }
                if resp.truncated {
                    println!("... [truncated]");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Edit {
            key,
            title,
            priority,
            body,
            expected_blake3,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let op = srx_proto::PlanMutationOp::UpdateTask {
                key,
                title,
                priority,
                body_markdown: body,
                expected_blake3_hex: expected_blake3,
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "edited {} [{}] ({}) {}",
                    resp.item.key, resp.item.status, resp.item.priority, resp.item.title
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Delete {
            key,
            expected_blake3,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let op = srx_proto::PlanMutationOp::DeleteTask {
                key,
                expected_blake3_hex: expected_blake3,
            };
            let resp: srx_proto::PlanMutationResponse = client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::PLAN_MUTATE,
                &op,
            )
            .map_err(|e| e.message)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!("deleted {} (deleted={})", resp.item.key, resp.deleted);
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Check { repo, json } => {
            let root = ConfinedDir::open(&repo).map_err(|e| e.to_string())?;
            let (items, mut diagnostics) = load_plan_workspace(&root)?;
            let edges = build_plan_edges(&items);
            diagnostics.extend(DefaultPlanEngine.validate_graph(&items, &edges));
            sort_plan_diagnostics(&mut diagnostics);
            let ok = diagnostics.is_empty();
            let out = serde_json::json!({
                "ok": ok,
                "item_count": items.len(),
                "edge_count": edges.len(),
                "diagnostics": diagnostics,
            });
            if json {
                print_or_json(&out, true, "")?;
            } else if ok {
                println!("OK: {} plan item(s) checked.", items.len());
            } else {
                print_plan_diagnostics(&diagnostics);
                eprintln!(
                    "FAIL: {} diagnostic(s) across {} plan item(s).",
                    diagnostics.len(),
                    items.len()
                );
            }
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        PlanAction::Graph { repo } => {
            let root = ConfinedDir::open(&repo).map_err(|e| e.to_string())?;
            let (items, mut diagnostics) = load_plan_workspace(&root)?;
            let edges = build_plan_edges(&items);
            diagnostics.extend(DefaultPlanEngine.validate_graph(&items, &edges));
            sort_plan_diagnostics(&mut diagnostics);
            if !diagnostics.is_empty() {
                print_plan_diagnostics(&diagnostics);
                return Ok(ExitCode::FAILURE);
            }
            let rendered = DefaultPlanEngine
                .render_readme_blocks(&items, &edges)
                .map_err(|e| e.to_string())?;
            print!("{rendered}");
            Ok(ExitCode::SUCCESS)
        }
        PlanAction::Sync {
            repo,
            dry_run,
            check,
            json,
        } => cmd_plan_sync(&repo, dry_run, check, json),
    }
}

fn cmd_plan_sync(repo: &Path, dry_run: bool, check: bool, json: bool) -> Result<ExitCode, String> {
    let root = ConfinedDir::open(repo).map_err(|e| e.to_string())?;
    let plan_dir = root.as_path().join("plan");
    let plan_meta = std::fs::symlink_metadata(&plan_dir).map_err(|e| {
        format!("plan/ directory unavailable: {e}. Create plan/ or pass --repo <path>.")
    })?;
    if plan_meta.file_type().is_symlink() || !plan_meta.file_type().is_dir() {
        return Err("plan/ must be a non-symlink directory inside repository root.".to_owned());
    }

    let locker = AdvisoryFileLock::new();
    let _lock_guard = if !dry_run && !check {
        let lp = plan_lock_path(root.as_path());
        let acquired = locker
            .try_lock_exclusive(&lp)
            .map_err(|e| format!("Failed to acquire plan lock: {e}"))?;
        if !acquired {
            return Err(format!(
                "Another process holds the plan lock: {lp}. Retry after it finishes."
            ));
        }
        Some(PlanLockGuard {
            locker: &locker,
            path: lp,
        })
    } else {
        None
    };

    run_plan_sync_locked(&root, dry_run, check, json)
}

fn run_plan_sync_locked(
    root: &ConfinedDir,
    dry_run: bool,
    check: bool,
    json: bool,
) -> Result<ExitCode, String> {
    let (items, mut diagnostics) = load_plan_workspace(root)?;
    let edges = build_plan_edges(&items);
    diagnostics.extend(DefaultPlanEngine.validate_graph(&items, &edges));
    sort_plan_diagnostics(&mut diagnostics);
    if !diagnostics.is_empty() {
        if json {
            let out = serde_json::json!({
                "ok": false,
                "changed": false,
                "checked": check,
                "dry_run": dry_run,
                "path": "plan/README.md",
                "item_count": items.len(),
                "diagnostics": diagnostics,
            });
            print_or_json(&out, true, "")?;
        } else {
            print_plan_diagnostics(&diagnostics);
        }
        return Ok(ExitCode::FAILURE);
    }

    let fs = NativeFs;
    let readme_abs = root.as_path().join("plan/README.md");
    let existing = match std::fs::symlink_metadata(&readme_abs) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(
                    "plan/README.md must be a regular non-symlink file. Replace it with a normal file."
                        .to_owned(),
                );
            }
            let bytes = fs
                .read_capped_under(root, "plan/README.md", MAX_PLAN_DOC_BYTES as u64 + 1)
                .map_err(|e| e.to_string())?;
            if bytes.len() > MAX_PLAN_DOC_BYTES {
                return Err(
                    "plan/README.md exceeds 256 KiB cap. Reduce document size to 256 KiB or less."
                        .to_owned(),
                );
            }
            let text = String::from_utf8(bytes).map_err(|e| {
                format!("plan/README.md is not valid UTF-8: {e}. Save it as UTF-8.")
            })?;
            Some(text)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Failed to read metadata for plan/README.md: {e}")),
    };

    let synced = sync_readme_guarded_blocks(existing.as_deref(), &items, &edges)
        .map_err(|e| e.to_string())?;
    let changed = existing.as_deref() != Some(synced.as_str());

    if check {
        let ok = !changed;
        let out = serde_json::json!({
            "ok": ok,
            "changed": changed,
            "checked": true,
            "path": "plan/README.md",
            "item_count": items.len(),
        });
        if json {
            print_or_json(&out, true, "")?;
        } else if ok {
            println!("OK: plan/README.md is up to date.");
        } else {
            eprintln!("FAIL: plan/README.md is out of date. Run `srx plan sync`.");
        }
        return Ok(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    if dry_run {
        let out = serde_json::json!({
            "ok": true,
            "changed": changed,
            "dry_run": true,
            "path": "plan/README.md",
            "item_count": items.len(),
        });
        let human = if changed {
            "DRY RUN: plan/README.md requires an update."
        } else {
            "DRY RUN: plan/README.md is up to date."
        };
        print_or_json(&out, json, human)?;
        return Ok(ExitCode::SUCCESS);
    }

    if changed {
        fs.write_atomic_under(root, "plan/README.md", synced.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let out = serde_json::json!({
        "ok": true,
        "changed": changed,
        "path": "plan/README.md",
        "item_count": items.len(),
    });
    let human = if changed {
        "OK: updated plan/README.md."
    } else {
        "OK: plan/README.md is up to date."
    };
    print_or_json(&out, json, human)?;
    Ok(ExitCode::SUCCESS)
}

fn plan_lock_path(canonical_repo: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_repo.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let repo_hash: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let dir = if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("srx/default")
    } else if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("srx/default")
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home).join(".local/state/srx/default")
    } else {
        canonical_repo.join(".git/srx-locks")
    };
    dir.join(format!("{repo_hash}.plan.lock"))
        .to_string_lossy()
        .into_owned()
}

fn sort_plan_diagnostics(diagnostics: &mut [PlanDiagnostic]) {
    diagnostics.sort_by(|a, b| {
        a.key_or_path
            .cmp(&b.key_or_path)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn print_plan_diagnostics(diagnostics: &[PlanDiagnostic]) {
    for d in diagnostics {
        eprintln!("[{}] {}: {}", d.code, d.key_or_path, d.message);
    }
}

fn load_plan_workspace(
    root: &ConfinedDir,
) -> Result<(Vec<PlanItemSummary>, Vec<PlanDiagnostic>), String> {
    let plan_dir = root.as_path().join("plan");
    match std::fs::symlink_metadata(&plan_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(
                    "plan/ must be a non-symlink directory inside repository root.".to_owned(),
                );
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(e) => return Err(format!("Failed to read metadata for plan/: {e}")),
    }

    let fs = NativeFs;
    let engine = DefaultPlanEngine;
    let mut items = Vec::new();
    let mut diagnostics = Vec::new();

    for (subdir_rel, expect_epic) in [("plan/epics", true), ("plan/tasks", false)] {
        let subdir_path = root.as_path().join(subdir_rel);
        match std::fs::symlink_metadata(&subdir_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "{subdir_rel}/ must be a non-symlink directory inside repository root."
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("Failed to read metadata for {subdir_rel}/: {e}")),
        }

        let mut names = BTreeSet::new();
        for entry in std::fs::read_dir(&subdir_path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let fname = entry.file_name().into_string().map_err(|_| {
                format!(
                    "Found non-UTF-8 filename in {subdir_rel}/. Rename it with UTF-8 characters."
                )
            })?;
            if fname.ends_with(".md") {
                names.insert(fname);
            }
        }

        for fname in names {
            let Some(key) = fname.strip_suffix(".md") else {
                continue;
            };
            let rel = format!("{subdir_rel}/{fname}");
            let entry_path = subdir_path.join(&fname);
            if let Ok(meta) = std::fs::symlink_metadata(&entry_path) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "path escaped allowed root: symlink rejected at {rel}"
                    ));
                }
                if !meta.file_type().is_file() {
                    diagnostics.push(PlanDiagnostic {
                        key_or_path: rel,
                        code: "PLAN_PARSE_ERROR".to_owned(),
                        line: 1,
                        col: 1,
                        message: "Plan entry must be a regular file.".to_owned(),
                    });
                    continue;
                }
            }
            let bytes = match fs.read_capped_under(root, &rel, MAX_PLAN_DOC_BYTES as u64 + 1) {
                Ok(b) => b,
                Err(SysError::PathTraversal(msg)) => {
                    return Err(format!("path escaped allowed root: {msg}"));
                }
                Err(e) => {
                    diagnostics.push(PlanDiagnostic {
                        key_or_path: rel,
                        code: "PLAN_PARSE_ERROR".to_owned(),
                        line: 1,
                        col: 1,
                        message: e.to_string(),
                    });
                    continue;
                }
            };
            if bytes.len() > MAX_PLAN_DOC_BYTES {
                diagnostics.push(PlanDiagnostic {
                    key_or_path: rel,
                    code: "PLAN_OVERSIZED".to_owned(),
                    line: 1,
                    col: 1,
                    message: "Plan document exceeds 256 KiB cap. Reduce size to 256 KiB or less."
                        .to_owned(),
                });
                continue;
            }
            match engine.parse_meta_slice(key, &bytes) {
                Ok(item) => {
                    if expect_epic && item.kind != PlanKind::Epic {
                        diagnostics.push(PlanDiagnostic {
                            key_or_path: rel,
                            code: "PLAN_KIND_MISMATCH".to_owned(),
                            line: 1,
                            col: 1,
                            message: "Files under plan/epics/ must use kind = \"epic\".".to_owned(),
                        });
                    } else if !expect_epic && item.kind == PlanKind::Epic {
                        diagnostics.push(PlanDiagnostic {
                            key_or_path: rel,
                            code: "PLAN_KIND_MISMATCH".to_owned(),
                            line: 1,
                            col: 1,
                            message: "Store epic files under plan/epics/, not plan/tasks/."
                                .to_owned(),
                        });
                    }
                    items.push(item);
                }
                Err(KernelError::ConfigWeakenDenied(msg)) => {
                    diagnostics.push(PlanDiagnostic {
                        key_or_path: rel,
                        code: "PLAN_CONFIG_WEAKEN_DENIED".to_owned(),
                        line: 1,
                        col: 1,
                        message: msg,
                    });
                }
                Err(e) => {
                    diagnostics.push(PlanDiagnostic {
                        key_or_path: rel,
                        code: "PLAN_PARSE_ERROR".to_owned(),
                        line: 1,
                        col: 1,
                        message: e.to_string(),
                    });
                }
            }
        }
    }

    items.sort_by(|a, b| a.key.cmp(&b.key));
    sort_plan_diagnostics(&mut diagnostics);
    Ok((items, diagnostics))
}

fn cmd_surface(tui: bool, ui: bool, web: bool, kiosk_tv: bool, json: bool) -> Result<(), String> {
    let explicit = if tui {
        Some("Tui")
    } else if ui {
        Some("Gui")
    } else if web {
        Some("Web")
    } else if kiosk_tv {
        Some("TvKiosk")
    } else {
        None
    };
    let is_tty = std::io::stdout().is_terminal();
    let has_ssh =
        std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some();
    let has_display = cfg!(target_os = "macos")
        || cfg!(target_os = "windows")
        || std::env::var_os("DISPLAY").is_some()
        || std::env::var_os("WAYLAND_DISPLAY").is_some();
    let selected = if let Some(e) = explicit {
        e
    } else if !is_tty {
        "Cli"
    } else if has_ssh || !has_display {
        "Tui"
    } else {
        "Gui"
    };
    let out = serde_json::json!({
        "selected": selected,
        "is_tty": is_tty,
        "has_ssh": has_ssh,
        "has_display": has_display,
    });
    print_or_json(&out, json, selected)
}

fn shell_init_script(shell: ShellArg) -> &'static str {
    match shell {
        ShellArg::Zsh => {
            "# Sharbh zsh integration (OSC 133)\nif [ \"${SRX_SHELL_INTEGRATION:-1}\" != \"0\" ] && [ -z \"${TMUX:-}\" ] && [ -z \"${ZELLIJ:-}\" ]; then\n  _srx_precmd() { local rc=$?; printf '\\033]133;D;%s\\007\\033]133;A\\007' \"$rc\"; }\n  autoload -Uz add-zsh-hook; add-zsh-hook precmd _srx_precmd\nfi\n"
        }
        ShellArg::Bash => {
            "# Sharbh bash integration (Bash 3.2+, OSC 133)\nif [ \"${SRX_SHELL_INTEGRATION:-1}\" != \"0\" ] && [ -z \"${TMUX:-}\" ] && [ -z \"${ZELLIJ:-}\" ]; then\n  _srx_prompt_cmd() { local rc=$?; printf '\\033]133;D;%s\\007\\033]133;A\\007' \"$rc\"; }\n  PROMPT_COMMAND=\"_srx_prompt_cmd${PROMPT_COMMAND:+;$PROMPT_COMMAND}\"\nfi\n"
        }
        ShellArg::Fish => {
            "# Sharbh fish 4.0+ integration (native OSC 133 detected; zero duplicate hooks)\n"
        }
        ShellArg::Nushell => "# Sharbh nushell integration (respects shell_integration.osc133)\n",
        ShellArg::Sh => {
            "# Sharbh POSIX sh minimal integration\nif [ \"${SRX_SHELL_INTEGRATION:-1}\" != \"0\" ]; then printf '\\033]133;A\\007'; fi\n"
        }
    }
}

fn parse_autonomy(raw: &str) -> Result<AutonomyMode, String> {
    match raw {
        "Manual" => Ok(AutonomyMode::Manual),
        "PairXp" => Ok(AutonomyMode::PairXp),
        "SupervisedWave" => Ok(AutonomyMode::SupervisedWave),
        "DarkFactory" => Ok(AutonomyMode::DarkFactory),
        other => Err(format!("unknown autonomy mode: {other}")),
    }
}

fn parse_sandbox(raw: &str) -> Result<SandboxTier, String> {
    match raw {
        "Tier1MicroVm" => Ok(SandboxTier::Tier1MicroVm),
        "Tier2OsSandbox" => Ok(SandboxTier::Tier2OsSandbox),
        "Tier3WorktreeOnly" => Ok(SandboxTier::Tier3WorktreeOnly),
        other => Err(format!("unknown sandbox tier: {other}")),
    }
}

pub(crate) fn parse_egress(raw: &str) -> Result<EgressTier, String> {
    match raw {
        "AirgapLocal" | "airgap-local" | "airgap_local" | "airgap" => Ok(EgressTier::AirgapLocal),
        "LanVpnMesh" | "lan-vpn-mesh" | "lan_vpn_mesh" | "lan" => Ok(EgressTier::LanVpnMesh),
        "InternetRelay" | "internet-relay" | "internet_relay" | "internet" => {
            Ok(EgressTier::InternetRelay)
        }
        other => Err(format!("unknown egress tier: {other}")),
    }
}

pub(crate) fn parse_intent(raw: &str) -> Result<srx_proto::ModelIntent, String> {
    match raw.to_ascii_lowercase().as_str() {
        "quick" => Ok(srx_proto::ModelIntent::Quick),
        "standard" => Ok(srx_proto::ModelIntent::Standard),
        "deep" => Ok(srx_proto::ModelIntent::Deep),
        "verify" => Ok(srx_proto::ModelIntent::Verify),
        "local-private" | "local_private" => Ok(srx_proto::ModelIntent::LocalPrivate),
        "edit-predict" | "edit_predict" => Ok(srx_proto::ModelIntent::EditPredict),
        other => Err(format!("unknown intent: {other}")),
    }
}

pub(crate) fn exit_code_for_error_code(code: Option<&str>) -> ExitCode {
    match code {
        Some("airgap_blocked" | "policy_denied" | "unauthorized_plane") => ExitCode::from(2),
        Some("insufficient_memory" | "prompt_too_large" | "weight_digest_mismatch") => {
            ExitCode::from(3)
        }
        _ => ExitCode::from(1),
    }
}

fn emit_rpc_error(err: &client::RpcClientError) -> ExitCode {
    eprintln!("ERROR: {err}");
    exit_code_for_error_code(err.code.as_deref())
}

fn cmd_doctor_verify_local(state_dir: Option<PathBuf>, json: bool) -> ExitCode {
    let dir = state_dir.unwrap_or_else(default_state_dir);
    let resp: srx_proto::DoctorLocalResponse = match client::rpc_call_empty_structured(
        &dir,
        srx_proto::SocketPlane::Client,
        srx_proto::rpc_kind::CMD_LLM_DOCTOR_LOCAL,
    ) {
        Ok(r) => r,
        Err(err) => return emit_rpc_error(&err),
    };
    if json {
        match serde_json::to_string_pretty(&resp) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("ERROR: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        println!(
            "local total_mib={} available_mib={} cas_models={} engines={}",
            resp.total_mib,
            resp.available_mib,
            resp.cas_model_count,
            if resp.discovered_engines.is_empty() {
                "none".to_owned()
            } else {
                resp.discovered_engines.join(",")
            }
        );
    }
    ExitCode::SUCCESS
}

fn cmd_model(action: ModelAction) -> ExitCode {
    match action {
        ModelAction::Import {
            path,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::ModelImportRequest {
                source_path: path.display().to_string(),
            };
            let resp: srx_proto::ModelImportResponse = match client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::CMD_LLM_MODEL_IMPORT,
                &req,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            if json {
                match serde_json::to_string_pretty(&resp) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "imported sha256={} bytes={} estimated_mib={}",
                    resp.sha256, resp.bytes, resp.estimated_mib
                );
            }
            ExitCode::SUCCESS
        }
    }
}

fn cmd_route(action: RouteAction) -> ExitCode {
    match action {
        RouteAction::Explain {
            intent,
            egress,
            state_dir,
            json,
        } => {
            let intent_val = match parse_intent(&intent) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(1);
                }
            };
            let egress_val = match parse_egress(&egress) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(1);
                }
            };
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::RouteExplainRequest {
                intent: intent_val,
                egress_tier: egress_val,
            };
            let resp: srx_proto::RouteExplainResponse = match client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::CMD_LLM_ROUTE_EXPLAIN,
                &req,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            if json {
                match serde_json::to_string_pretty(&resp) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!("decision={} reason={}", resp.decision, resp.reason);
            }
            ExitCode::SUCCESS
        }
    }
}

fn cmd_llm(action: LlmAction) -> ExitCode {
    match action {
        LlmAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: srx_proto::LlmStatusResponse = match client::rpc_call_empty_structured(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::CMD_LLM_STATUS,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            if json {
                match serde_json::to_string_pretty(&resp) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "mode={} local_infer={} active_engine={} active_device={} kv_backend={} kv_quant={} kv_cache_bytes={} active_grants={}",
                    resp.mode,
                    resp.local_infer,
                    resp.active_engine.as_deref().unwrap_or("none"),
                    resp.active_device.as_deref().unwrap_or("none"),
                    resp.kv_backend.as_deref().unwrap_or("none"),
                    resp.kv_quant.as_deref().unwrap_or("none"),
                    resp.kv_cache_bytes.unwrap_or(0),
                    resp.active_grants
                );
            }
            ExitCode::SUCCESS
        }
        LlmAction::Rollback {
            to_interop,
            state_dir,
            json,
        } => {
            if !to_interop {
                eprintln!("ERROR: pass --to-interop");
                return ExitCode::from(1);
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::RollbackRequest {
                target: srx_proto::LlmEngineMode::Interop,
            };
            let resp: serde_json::Value = match client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Admin,
                srx_proto::rpc_kind::CMD_LLM_ROLLBACK,
                &req,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            let _ = print_or_json(&resp, json, "rolled back to interop");
            ExitCode::SUCCESS
        }
        LlmAction::ResetQuarantine {
            worker,
            account,
            state_dir,
            json,
        } => {
            if worker.is_none() && account.is_none() {
                eprintln!("ERROR: specify --worker <uuid> or --account <uuid>");
                return ExitCode::from(1);
            }
            let worker_id = match worker {
                Some(ref raw) => match uuid::Uuid::parse_str(raw) {
                    Ok(u) => Some(*u.as_bytes()),
                    Err(e) => {
                        eprintln!("ERROR: invalid --worker uuid '{raw}': {e}");
                        return ExitCode::from(1);
                    }
                },
                None => None,
            };
            let account_id = match account {
                Some(ref raw) => match uuid::Uuid::parse_str(raw) {
                    Ok(u) => Some(*u.as_bytes()),
                    Err(e) => {
                        eprintln!("ERROR: invalid --account uuid '{raw}': {e}");
                        return ExitCode::from(1);
                    }
                },
                None => None,
            };
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::ResetQuarantineRequest {
                worker_id,
                account_id,
            };
            let resp: serde_json::Value = match client::rpc_call_structured(
                &dir,
                srx_proto::SocketPlane::Admin,
                srx_proto::rpc_kind::CMD_LLM_RESET_QUARANTINE,
                &req,
            ) {
                Ok(r) => r,
                Err(err) => return emit_rpc_error(&err),
            };
            let _ = print_or_json(&resp, json, "quarantine reset requested");
            ExitCode::SUCCESS
        }
        LlmAction::Fit {
            path,
            ctx,
            budget_mib,
            bandwidth_gbs,
            device,
            calibration_file,
            json,
        } => {
            let bin = srx_sys::resolve_helper_bin("srx-llm")
                .unwrap_or_else(|| PathBuf::from(srx_sys::platform_bin_name("srx-llm")));
            let mut cmd = std::process::Command::new(&bin);
            cmd.arg("fit").arg(&path).args(["--ctx", &ctx.to_string()]);
            if let Some(b) = budget_mib {
                cmd.args(["--budget-mib", &b.to_string()]);
            }
            if let Some(bw) = bandwidth_gbs {
                cmd.args(["--bandwidth-gbs", &bw.to_string()]);
            }
            if let Some(ref dev) = device {
                cmd.args(["--device", dev]);
            }
            if let Some(ref cal) = calibration_file {
                cmd.arg("--calibration-file").arg(cal);
            }
            if json {
                cmd.arg("--json");
            }
            match cmd.status() {
                Ok(status) => match status.code() {
                    Some(0) => ExitCode::SUCCESS,
                    Some(code) => ExitCode::from(code.clamp(1, 255) as u8),
                    None => ExitCode::from(1),
                },
                Err(e) => {
                    eprintln!("ERROR: failed to launch '{}': {e}", bin.display());
                    ExitCode::from(1)
                }
            }
        }
        LlmAction::Recommend {
            use_case,
            ctx,
            budget_mib,
            bandwidth_gbs,
            idle,
            limit,
            json,
        } => {
            let bin = srx_sys::resolve_helper_bin("srx-llm")
                .unwrap_or_else(|| PathBuf::from(srx_sys::platform_bin_name("srx-llm")));
            let mut cmd = std::process::Command::new(&bin);
            cmd.arg("recommend")
                .args(["--use-case", &use_case])
                .args(["--limit", &limit.to_string()]);
            if let Some(c) = ctx {
                cmd.args(["--ctx", &c.to_string()]);
            }
            if let Some(b) = budget_mib {
                cmd.args(["--budget-mib", &b.to_string()]);
            }
            if let Some(bw) = bandwidth_gbs {
                cmd.args(["--bandwidth-gbs", &bw.to_string()]);
            }
            if idle {
                cmd.arg("--idle");
            }
            if json {
                cmd.arg("--json");
            }
            match cmd.status() {
                Ok(status) => match status.code() {
                    Some(0) => ExitCode::SUCCESS,
                    Some(code) => ExitCode::from(code.clamp(1, 255) as u8),
                    None => ExitCode::from(1),
                },
                Err(e) => {
                    eprintln!("ERROR: failed to launch '{}': {e}", bin.display());
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn find_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start;
    loop {
        if cur.join("Cargo.toml").is_file() && cur.join("crates/srx-xtask/Cargo.toml").is_file() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_bench(
    verify_16gb: bool,
    engine: &str,
    model: Option<PathBuf>,
    worker_bin: Option<PathBuf>,
    endpoint: Option<String>,
    duration_secs: u64,
    corpus: Option<PathBuf>,
    with_cargo_check: bool,
) -> ExitCode {
    if !verify_16gb {
        eprintln!("ERROR: pass --verify-16gb");
        return ExitCode::from(1);
    }
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: cannot resolve current directory: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(repo_root) = find_repo_root(&cwd) else {
        eprintln!(
            "ERROR: `srx bench --verify-16gb` must run inside the Sharbh repository (run `cargo xtask bench local-16gb` from the repo root)"
        );
        return ExitCode::from(1);
    };
    let mut cmd = std::process::Command::new("cargo");
    cmd.current_dir(&repo_root)
        .args(["xtask", "bench", "local-16gb"])
        .args(["--engine", engine])
        .args(["--duration-secs", &duration_secs.to_string()]);
    if let Some(m) = model {
        cmd.arg("--model").arg(m);
    }
    if let Some(w) = worker_bin {
        cmd.arg("--worker-bin").arg(w);
    }
    if let Some(ep) = endpoint {
        cmd.args(["--endpoint", &ep]);
    }
    if let Some(c) = corpus {
        cmd.arg("--corpus").arg(c);
    }
    if with_cargo_check {
        cmd.arg("--with-cargo-check");
    }
    match cmd.status() {
        Ok(status) => match status.code() {
            Some(0) => ExitCode::SUCCESS,
            Some(code) => ExitCode::from(code.clamp(1, 255) as u8),
            None => ExitCode::from(1),
        },
        Err(e) => {
            eprintln!("ERROR: failed to launch `cargo xtask bench local-16gb`: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_xtask_passthrough(subcmd: &str, args: &[String]) -> ExitCode {
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: cannot resolve current directory: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(repo_root) = find_repo_root(&cwd) else {
        eprintln!(
            "ERROR: `srx {subcmd}` must run inside the Sharbh repository (run `cargo xtask {subcmd}` from the repo root)"
        );
        return ExitCode::from(1);
    };
    let mut cmd = std::process::Command::new("cargo");
    cmd.current_dir(&repo_root)
        .args(["xtask", subcmd])
        .args(args);
    match cmd.status() {
        Ok(status) => match status.code() {
            Some(0) => ExitCode::SUCCESS,
            Some(code) => ExitCode::from(code.clamp(1, 255) as u8),
            None => ExitCode::from(1),
        },
        Err(e) => {
            eprintln!("ERROR: failed to launch `cargo xtask {subcmd}`: {e}");
            ExitCode::from(1)
        }
    }
}

pub(crate) fn default_state_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("srx/daemon");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/state/srx/daemon");
    }
    std::env::temp_dir().join("srx-daemon")
}

pub(crate) fn print_or_json(
    val: &serde_json::Value,
    json: bool,
    human: &str,
) -> Result<(), String> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
        );
    } else {
        println!("{human}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // T-INF-21: Structured exit code mapping and kebab-case egress parsing.
    #[test]
    fn cli_exit_codes() {
        assert_eq!(
            exit_code_for_error_code(Some("airgap_blocked")),
            ExitCode::from(2)
        );
        assert_eq!(
            exit_code_for_error_code(Some("policy_denied")),
            ExitCode::from(2)
        );
        assert_eq!(
            exit_code_for_error_code(Some("unauthorized_plane")),
            ExitCode::from(2)
        );
        assert_eq!(
            exit_code_for_error_code(Some("insufficient_memory")),
            ExitCode::from(3)
        );
        assert_eq!(
            exit_code_for_error_code(Some("prompt_too_large")),
            ExitCode::from(3)
        );
        assert_eq!(
            exit_code_for_error_code(Some("weight_digest_mismatch")),
            ExitCode::from(3)
        );
        assert_eq!(
            exit_code_for_error_code(Some("bad_request")),
            ExitCode::from(1)
        );
        assert_eq!(
            exit_code_for_error_code(Some("llm_unavailable")),
            ExitCode::from(1)
        );
        assert_eq!(exit_code_for_error_code(None), ExitCode::from(1));

        assert_eq!(
            parse_egress("airgap-local").ok(),
            Some(EgressTier::AirgapLocal)
        );
        assert_eq!(
            parse_egress("lan-vpn-mesh").ok(),
            Some(EgressTier::LanVpnMesh)
        );
        assert_eq!(
            parse_egress("internet-relay").ok(),
            Some(EgressTier::InternetRelay)
        );
        assert_eq!(
            parse_egress("AirgapLocal").ok(),
            Some(EgressTier::AirgapLocal)
        );
    }
}
