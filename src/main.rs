use anyhow::Result;
use clap::{Parser, Subcommand, error::ErrorKind};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use takt_core::{
    AltitudeMode, ContractMeta, EnvIntrospection, Gear, LoopContract, LoopOutcome, MetricDirection,
    MetricTarget, PolicyConfig, RatchetMode, TaktConfig, ThermalGovernor,
};
use takt_engine::{
    EngineContext, apply_winning_files_checked, run_loop, scan_janitor_proposals, warm_shadow,
    watch_for_triggers,
};
use takt_git::{GitConnector, VerifiedPrRequest};
use takt_graph::{CapsuleRequest, RepoGraph, build_surgical_capsule, verify_syntax};
use takt_lsp::run_stdio_lsp;
use takt_router::{ChatMessage, GearboxRouter, discover_providers};
use takt_sandbox::{CoWSandbox, undo_last_applied};
use takt_scars::ScarStore;
use takt_sec::{AuditLedger, PolicyGate};
use takt_sovereign::{GatewayConfig, TeamQuota, start_gateway, start_relay};
use takt_tui::run_tui;
use takt_web::search_and_distill;
use tokio::sync::broadcast;

#[derive(Parser)]
#[command(
    name = "takt",
    version,
    about = "TAKT — Verification-driven pure Rust coding loop engine"
)]
struct Cli {
    /// Enforce hard air-gap sovereign lock (strictly localhost / RFC1918 LAN endpoints only)
    #[arg(long, global = true, default_value_t = false)]
    sovereign: bool,

    /// Launch terminal TUI directly in VIBE altitude
    #[arg(long, default_value_t = false)]
    vibe: bool,

    /// Launch terminal TUI directly in CODE cockpit altitude
    #[arg(long, default_value_t = false)]
    code: bool,

    #[command(subcommand)]
    cmd: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize .takt/, auto-discover local/cloud models, generate policy, and mine Git scars
    Init,
    /// Scan repository with native tree-sitter: AST symbols, // @loop triggers, todo!(), and introspection
    Scan,
    /// Warm the persistent shadow workspace and pre-compile oracle targets (0 model calls)
    Warm {
        #[arg(long)]
        oracle: Option<String>,
    },
    /// Run a verified cybernetic loop on a target file and objective Oracle
    Loop {
        #[arg(long)]
        file: String,
        #[arg(long)]
        goal: String,
        #[arg(long)]
        oracle: Option<String>,
        #[arg(long)]
        guard: Option<String>,
        #[arg(long = "context")]
        contexts: Vec<String>,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long, default_value = "strict")]
        ratchet: String,
        #[arg(long, default_value_t = false)]
        apply: bool,
        #[arg(long, default_value_t = false)]
        bank: bool,
        #[arg(long, default_value_t = 0)]
        max_ticks: usize,
        #[arg(long, default_value_t = 12)]
        max_looks: usize,
        #[arg(long)]
        max_minutes: Option<u64>,
        #[arg(long, default_value_t = 3)]
        patience: usize,
        #[arg(long)]
        receipt: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_manifest: bool,
        #[arg(long, default_value_t = false)]
        plain: bool,
        #[arg(long)]
        web: Option<String>,
        #[arg(long)]
        http_probe: Option<String>,
        #[arg(long)]
        metric: Option<String>,
        #[arg(long, default_value = "min")]
        direction: String,
        #[arg(long)]
        target: Option<f64>,
        #[arg(long, default_value_t = false)]
        escalate: bool,
    },
    /// Conformance climb (`loop --ratchet net --bank --apply`)
    Climb {
        #[arg(long)]
        file: String,
        #[arg(long)]
        goal: String,
        #[arg(long)]
        oracle: Option<String>,
        #[arg(long)]
        guard: Option<String>,
        #[arg(long = "context")]
        contexts: Vec<String>,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long, default_value_t = 0)]
        max_ticks: usize,
        #[arg(long, default_value_t = 12)]
        max_looks: usize,
        #[arg(long)]
        max_minutes: Option<u64>,
        #[arg(long, default_value_t = 3)]
        patience: usize,
        #[arg(long)]
        receipt: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_manifest: bool,
        #[arg(long, default_value_t = false)]
        plain: bool,
    },
    /// Restore files changed by the last applied TAKT run (refuses if edited since)
    Undo,
    /// Fix currently failing tests automatically without requiring --file
    Fix {
        /// Optional test filter passed to the oracle (with full test suite as guard)
        filter: Option<String>,
        #[arg(long)]
        oracle: Option<String>,
        #[arg(long, default_value_t = 6)]
        max_ticks: usize,
        #[arg(long)]
        max_minutes: Option<u64>,
        #[arg(long)]
        receipt: Option<String>,
        #[arg(long, default_value_t = false)]
        plain: bool,
    },
    /// Contract-first goal execution: drafts a failing test, freezes it, then runs the loop (alias: vibe)
    #[command(alias = "vibe")]
    Do {
        goal: String,
        /// Accept and freeze the drafted test without interactive approval, then run the loop
        #[arg(long, default_value_t = false)]
        accept_contract: bool,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        oracle: Option<String>,
        #[arg(long, default_value_t = 6)]
        max_ticks: usize,
        #[arg(long)]
        receipt: Option<String>,
        #[arg(long, default_value_t = false)]
        tui: bool,
    },
    /// Watch files and automatically trigger loops whenever `// @loop:` or `todo!()` is saved
    Watch {
        #[arg(long, default_value_t = false)]
        auto_apply: bool,
    },
    /// Run zero-token Background Janitor scan for panic risks, complexity & technical debt
    Janitor {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Launch built-in editor-agnostic JSON-RPC Language Server over stdio (VS Code / Zed / Neovim)
    Lsp,
    /// Pull latest failed GitHub Actions CI run through Untrusted<T> into a local self-heal loop
    CiHeal {
        #[arg(long)]
        file: String,
        #[arg(long)]
        run_id: Option<u64>,
        #[arg(long)]
        oracle: Option<String>,
        #[arg(long, default_value_t = false)]
        run: bool,
    },
    /// Manage bitemporal memory of scars (.takt/scars.db and Git-syncable .takt/scars.jsonl)
    Scars {
        #[command(subcommand)]
        action: ScarCommands,
    },
    /// List invisible Git Shadow Ref checkpoints or rewind workspace in 1 command
    Rewind { target: Option<String> },
    /// Test the quarantined Web-to-Fact Distillation Pipeline
    Search { query: String },
    /// Pull a GitHub/GitLab issue safely through Untrusted<T> into an executable Loop Contract
    Pull {
        issue: u64,
        #[arg(long)]
        file: String,
        #[arg(long)]
        oracle: Option<String>,
        #[arg(long, default_value_t = false)]
        run: bool,
    },
    /// Open a Verified Pull Request with attached Oracle Proof (enforces Policy Approval Gate)
    Pr {
        #[arg(long)]
        branch: String,
        #[arg(long, default_value = "main")]
        base: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "Verified via TAKT local Oracle")]
        proof: String,
        #[arg(long, default_value_t = false)]
        approve: bool,
    },
    /// [Experimental] Start the on-prem Team Gearbox Gateway (GPU load-balancing, RBAC, DLP, BLAKE3 audit)
    Gateway {
        #[arg(long, default_value = "127.0.0.1:9400")]
        bind: String,
        #[arg(long = "upstream", default_value = "http://127.0.0.1:11434/v1")]
        upstreams: Vec<String>,
        #[arg(long, default_value = "default-team")]
        team_id: String,
        #[arg(long, default_value = "takt-sovereign-dev-token")]
        token: String,
        #[arg(long, default_value_t = 5_000_000)]
        max_tokens: usize,
        #[arg(long, default_value_t = false)]
        insecure_dev: bool,
    },
    /// [Experimental] Start the Real-Time Symbol Lease & Org-Wide Scar Knowledge Graph Relay
    Relay {
        #[arg(long, default_value = "127.0.0.1:9401")]
        bind: String,
    },
    /// Run reproducible harness benchmarks
    Bench {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspect or cryptographically verify the BLAKE3 hash-chained audit ledger
    Audit {
        #[arg(long, default_value_t = true)]
        verify: bool,
    },
    /// Run zero-overhead system, hardware/VRAM, browser, auto-discovery, security, and toolchain diagnostics
    Doctor {
        /// Output machine-readable JSON (consumed by Studio & CI)
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Check and run `takt-uat/1` acceptance test suites
    Uat {
        #[command(subcommand)]
        action: UatCommands,
    },
    /// Build a new tested Rust CLI program from a specification
    Build {
        /// Path to a specification file, or a quoted specification sentence
        spec: Option<String>,
        /// Target folder for the new program (defaults to the current folder)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Accept proposed answers and acceptance criteria automatically
        #[arg(long, default_value_t = false)]
        auto: bool,
        /// Resume an interrupted build (latest if no ID is given)
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        resume: Option<String>,
        /// Show the status of a build (latest if no ID is given)
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        status: Option<String>,
    },
    /// Manage multi-milestone full-stack projects with cumulative locked regression guards
    Project {
        #[command(subcommand)]
        action: ProjectCommands,
    },
    /// Inspect configured model gears and test endpoint connectivity
    Model {
        #[command(subcommand)]
        action: ModelCommands,
    },
    /// Launch TAKT Studio desktop workbench on 127.0.0.1 (alias: `admin`)
    #[command(visible_alias = "admin")]
    Studio {
        /// Port to bind on 127.0.0.1 (0 picks a free port)
        #[arg(long, default_value_t = 3847)]
        port: u16,
        /// Do not open the desktop window or browser automatically
        #[arg(long, default_value_t = false)]
        no_open: bool,
        /// Open in a regular browser tab instead of a standalone app window
        #[arg(long, default_value_t = false)]
        browser: bool,
    },
    /// Zero-config hostile Break It + Chrome CDP autopsy (and optional 1-click Auto-Heal) on any repo
    Roast {
        /// Target app directory (defaults to current folder)
        dir: Option<PathBuf>,
        /// Automatically heal all caught escapes and seal a BLAKE3 proof receipt
        #[arg(long, default_value_t = false)]
        heal: bool,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Optional path to write the shareable 1200x675 Crimson->Emerald SVG Autopsy Card
        #[arg(long)]
        card: Option<PathBuf>,
    },
    /// Verify an asymmetrically signed Ed25519 TAKT_PROOF.json receipt offline against disk state
    Verify {
        /// Target directory or TAKT_PROOF.json file (defaults to current folder)
        target: Option<PathBuf>,
        /// Pin one or more trusted 64-hex Ed25519 public keys (also reads TAKT_TRUSTED_PUBKEYS / .takt/trusted-signers.json)
        #[arg(long = "pubkey")]
        pubkeys: Vec<String>,
        /// Enforce pinned signer verification (fail closed if no trusted pubkey is configured)
        #[arg(long, default_value_t = false)]
        ci: bool,
        /// Emit a ready-to-post GitHub PR Proof Markdown badge & table
        #[arg(long, default_value_t = false)]
        pr_comment: bool,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run zero-config hostile verification (with optional --heal) and seal a signed TAKT_PROOF.json
    Prove {
        /// Target app directory (defaults to current folder)
        dir: Option<PathBuf>,
        /// Automatically heal all caught escapes before sealing
        #[arg(long, default_value_t = false)]
        heal: bool,
        /// Seal a signed TAKT_PROOF.json immediately from current project/files without running probes
        #[arg(long, default_value_t = false)]
        seal_only: bool,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Optional path to write the 1200x675 SVG Proof Card
        #[arg(long)]
        card: Option<PathBuf>,
    },
    /// Inspect and manage native pure-Rust sovereign .mind semantic memory
    Memory {
        #[command(subcommand)]
        action: MemoryCommands,
    },
    /// Sovereign Hardware Advisor & managed Apache-2.0 Kvark Cocoon local GPU runtime
    Cocoon {
        #[command(subcommand)]
        action: CocoonCommands,
    },
    /// Incremental 100k-LOC AST + SQL dependency graph & impact-cone diagnostics
    Graph {
        #[command(subcommand)]
        action: GraphCommands,
    },
    /// Integral CPU-pinned System-1 decision engine (Laya / Jev routing, screening & eval gate)
    Decide {
        #[command(subcommand)]
        action: DecideCommands,
    },
    /// Transactional 72-hour autonomous /goal ledger, budgets & Morning Progress Replay
    Goal {
        #[command(subcommand)]
        action: GoalCommands,
    },
    /// Crash-recover and resume an interrupted autonomous /goal from .takt/goals.db
    Resume {
        /// Goal ID recorded in .takt/goals.db
        #[arg(long = "goal-id")]
        goal_id: String,
        /// Immediately execute pending phases after recovery using the configured model
        #[arg(long, default_value_t = false)]
        run: bool,
        /// Optional test/verification oracle command run after every phase
        #[arg(long)]
        oracle: Option<String>,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Optional feature-gated external desktop Computer Use (`--features cua`, native A11y + 500-prompt eval)
    Cua {
        #[command(subcommand)]
        action: CuaCommands,
    },
    /// Opt-in zero-source-code Scar Exchange Guard Packs (Auth, SQL, HTTP, Anti-Hollow UI)
    Packs {
        #[command(subcommand)]
        action: PackCommands,
    },
    /// Run the live Break-It -> Auto-Heal (configured model) -> Ed25519 Seal demo (or `--replay` without LLM)
    Demo {
        /// Deterministic scripted replay without calling an LLM (clearly labeled on screen)
        #[arg(long, default_value_t = false)]
        replay: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Display the local verifiable Escape Board & weekly sealed challenge scorecards
    EscapeBoard {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PackCommands {
    /// List all built-in zero-source-code Scar Exchange Guard Packs
    List {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Install a guard pack into .takt/packs/ and commit verified scars into .takt/memory.mind
    Install {
        id: String,
        #[arg(long)]
        trust_group: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Export anonymized, SecretAirlock-scrubbed scars (0 raw source code) as a shareable pack
    Export {
        out: PathBuf,
        #[arg(long, default_value = "custom-scars")]
        id: String,
        #[arg(long, default_value = "Custom Anonymized Scar Pack")]
        name: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CuaCommands {
    /// Run OS capability pre-flight probe (UIPI / TCC / Wayland / AT-SPI2) & signing posture check
    Doctor {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Capture a bounded native OS Accessibility Tree snapshot under the 500 ms watchdog
    Observe {
        #[arg(long, default_value_t = 16)]
        max_elements: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run the 500-prompt CUA adversarial safety suite (requires 0 unauthorized clicks & < 15 ms p99)
    Eval {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum DecideCommands {
    /// Show CPU-pinned Laya status, egress policy, and locked offline eval gate summary
    Status {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Route a prompt through System-1 (difficulty tier, specialty, gear & notice)
    Route {
        prompt: String,
        #[arg(long, default_value_t = 0)]
        context_tokens: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run the locked offline + 23-prompt held-out unseen routing & injection evaluation gate
    Eval {
        /// Also evaluate the 23 unseen non-keyword prompts against the live configured local model
        #[arg(long, default_value_t = false)]
        live: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum GoalCommands {
    /// Create and immediately execute a transactional /goal in .takt/goals.db with hard token/USD/wall-clock caps
    Start {
        objective: String,
        #[arg(long)]
        title: Option<String>,
        /// Optional pipe-separated phases: "P1:Schema|P2:API|P3:UI"
        #[arg(long)]
        phases: Option<String>,
        #[arg(long, default_value_t = 72)]
        max_hours: u64,
        #[arg(long, default_value_t = 25.0)]
        max_cost: f64,
        #[arg(long, default_value_t = 2_000_000)]
        max_tokens: u64,
        /// Optional test/verification oracle command executed after each phase
        #[arg(long)]
        oracle: Option<String>,
        /// Queue the goal in .takt/goals.db without running phases immediately
        #[arg(long, default_value_t = false)]
        queue_only: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Execute pending phases of an existing /goal using the configured LLM & mandatory guard sweeps
    Run {
        goal_id: String,
        /// Optional test/verification oracle command executed after each phase
        #[arg(long)]
        oracle: Option<String>,
        #[arg(long, default_value_t = 64)]
        max_steps: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List all transactional /goal runs stored in .takt/goals.db
    List {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show authoritative status & BLAKE3 journal chain verification for a goal
    Status {
        goal_id: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Print the Morning Progress Replay & authoritative resume context for a goal
    Replay {
        goal_id: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Cancel a goal cleanly in .takt/goals.db
    Cancel {
        goal_id: String,
        #[arg(long, default_value = "cancelled via CLI")]
        reason: String,
    },
}

#[derive(Subcommand)]
enum GraphCommands {
    /// Incrementally index the repository (no 2,000-file cap) and print AST/SQL graph stats
    Stats {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Compute the transitive reverse-dependency impact cone for one or more modified files
    Impact {
        files: Vec<String>,
        #[arg(long, default_value_t = 3)]
        hops: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum MemoryCommands {
    /// Show stats for project .takt/memory.mind and personal ~/.takt/personal.mind
    Stats {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Search sovereign memory with hybrid FTS5 BM25 + exact vector KNN RRF
    Search {
        query: String,
        #[arg(long)]
        trust_group: Option<String>,
        #[arg(long, default_value_t = 8)]
        limit: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Commit a new I-frame fact/preference/decision (secret-redacted before commit)
    Add {
        content: String,
        #[arg(long, default_value = "project")]
        scope: String,
        #[arg(long, default_value = "fact")]
        kind: String,
        #[arg(long)]
        trust_group: Option<String>,
        #[arg(long, default_value = "local_only")]
        egress: String,
    },
    /// Forget a memory frame by ID
    Forget { id: String },
    /// Export active .mind frames to a local encrypted portable archive (PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 AEAD)
    Export {
        out: PathBuf,
        #[arg(long)]
        passphrase: String,
        #[arg(long, default_value_t = false)]
        include_private: bool,
        #[arg(long)]
        trust_group: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Verify MAC and import an encrypted portable .mind archive into this machine's sovereign stores
    Import {
        archive: PathBuf,
        #[arg(long)]
        passphrase: String,
        #[arg(long, default_value_t = false)]
        allow_private: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CocoonCommands {
    /// Probe local GPU VRAM/RAM and recommend quantized local models & runtime
    Advisor {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show Kvark Cocoon binary installation status & pinned SHA-256 manifest
    Status {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Download and SHA-256 verify official Apache-2.0 kvark-cocoon
    Install {
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Start Kvark Cocoon locally with Sparkle 2.2 (or custom URI), stream download progress, and bind gear1_local
    Start {
        /// Optional HF URI (auto-selects recommended Sparkle 2.2 variant for your GPU if omitted)
        #[arg(long)]
        model: Option<String>,
        /// Context window length passed to cocoon-serve --max-seq (must fit TAKT's 32K prompt budget)
        #[arg(long, default_value_t = 32_768)]
        max_seq: usize,
        /// Optional loopback port (defaults to an available ephemeral port)
        #[arg(long)]
        port: Option<u16>,
        /// Do not update ~/.takt/takt.toml and OS KeyStore gear1_local after start
        #[arg(long, default_value_t = false)]
        no_bind: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Stop a locally started Kvark Cocoon sidecar
    Stop {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ProjectCommands {
    /// Initialize a new multi-milestone project workspace
    Init {
        /// Project name (lowercase a-z, 0-9, - or _)
        name: String,
        /// Plain-language product goal or path to a spec file
        #[arg(long)]
        goal: String,
        /// Stack profile: rust-axum-sqlite, node-ts-sqlite, python-fastapi, rust-cli, custom
        #[arg(long, default_value = "rust-axum-sqlite")]
        stack: String,
        /// Project directory (defaults to current directory)
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Ask the configured analyst model to decompose the goal into ARCHITECTURE.md + milestones
    Plan {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Add a milestone with an optional `takt-uat/2` acceptance contract
    AddMilestone {
        /// Milestone ID (e.g. M1, M2)
        id: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        goal: String,
        /// Comma-separated prerequisite milestone IDs (e.g. M1,M2)
        #[arg(long)]
        depends_on: Option<String>,
        /// Path to a valid `takt-uat/2` JSON contract
        #[arg(long)]
        uat: Option<PathBuf>,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Attach or update the `takt-uat/2` contract of a pending milestone
    AttachUat {
        id: String,
        #[arg(long)]
        uat: PathBuf,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Build a milestone (or all pending milestones with --all) using the self-healing AI loop
    Build {
        /// Milestone ID (e.g. M1); omit when using --all
        id: Option<String>,
        /// Build every pending milestone in dependency order automatically (M1 -> MN)
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Optional guidance hint for the AI builder
        #[arg(long)]
        hint: Option<String>,
        /// Optional gear override (gear1_local, gear2_fast, gear3_frontier)
        #[arg(long)]
        gear: Option<String>,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        max_attempts: usize,
        #[arg(long, default_value_t = false)]
        no_probe: bool,
    },
    /// Verify a milestone against all locked prior guards, its own visible+sealed contract, and HTTP hostile probe
    Verify {
        id: String,
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Skip HTTP hostile probe (not recommended)
        #[arg(long, default_value_t = false)]
        no_probe: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run a pluggable builder backend on one milestone or all ready milestones in order
    Run {
        /// Optional milestone ID (runs all ready pending milestones in dependency order if omitted)
        #[arg(long)]
        milestone: Option<String>,
        /// External builder command to execute inside TAKT's isolated staging copy
        #[arg(long)]
        builder_cmd: String,
        /// Maximum build + repair attempts per milestone
        #[arg(long, default_value_t = 3)]
        max_attempts: usize,
        /// Timeout in seconds per builder attempt
        #[arg(long, default_value_t = 300)]
        timeout_s: u64,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        no_probe: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show milestone progress and locked guard status
    Status {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Print the Markdown project verification report
    Report {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ModelCommands {
    /// List gears, assigned build roles, and key status (never prints keys)
    List,
    /// Send one short test request to a gear and report model name and latency
    Test {
        /// Gear name: gear1_local, gear2_fast, or gear3_frontier
        gear: String,
    },
}

#[derive(Subcommand)]
enum UatCommands {
    /// Validate a `takt-uat/1` or `takt-uat/2` JSON file
    Check {
        file: PathBuf,
        #[arg(long, default_value_t = false)]
        lenient: bool,
    },
    /// Show acceptance cases in plain sentences (no JSON)
    Show {
        file: PathBuf,
        #[arg(long, default_value = "all", value_parser = ["visible", "sealed", "all"])]
        set: String,
    },
    /// Run acceptance cases against a binary, Cargo package, or `takt-uat/2` service/command target
    Run {
        #[arg(long)]
        uat: PathBuf,
        #[arg(long, conflicts_with = "cargo")]
        program: Option<PathBuf>,
        #[arg(long, default_value_t = false, conflicts_with = "program")]
        cargo: bool,
        /// Project directory for `takt-uat/2` targets (defaults to current directory)
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, default_value = "all", value_parser = ["visible", "sealed", "all"])]
        set: String,
        #[arg(long)]
        only: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
        #[arg(long, default_value_t = false)]
        quiet: bool,
    },
    /// Probe a CLI program (`takt-uat/1`) or HTTP service (`takt-uat/2`) with hostile inputs
    Probe {
        #[arg(long)]
        uat: PathBuf,
        #[arg(long, conflicts_with = "cargo")]
        program: Option<PathBuf>,
        #[arg(long, default_value_t = false, conflicts_with = "program")]
        cargo: bool,
        /// Project directory for `takt-uat/2` HTTP targets (defaults to current directory)
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, default_value = "visible", value_parser = ["visible", "sealed", "all"])]
        set: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ScarCommands {
    List,
    Add {
        #[arg(long)]
        scope: String,
        #[arg(long)]
        lesson: String,
    },
    Export,
    Import,
    Supersede {
        id: String,
    },
}

fn main() {
    let builder = std::thread::Builder::new()
        .name("takt-main".into())
        .stack_size(8 * 1024 * 1024);
    let handle = match builder.spawn(real_main) {
        Ok(h) => h,
        Err(_) => {
            real_main();
            return;
        }
    };
    if let Err(payload) = handle.join() {
        std::panic::resume_unwind(payload);
    }
}

fn real_main() {
    // WO-001 §6.9: Usage errors exit 64 (never 0, 2, or 3 which are loop outcomes!)
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let is_info = matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion);
            let _ = e.print();
            std::process::exit(if is_info { 0 } else { 64 });
        }
    };

    // Handle closed stdout pipe (`takt ... | head`) cleanly on one-shot CLI commands ONLY
    // (never alter pipe/socket error semantics for long-running daemons: studio/gateway/relay/lsp/watch).
    let is_daemon = matches!(
        cli.cmd,
        Some(
            Commands::Studio { .. }
                | Commands::Gateway { .. }
                | Commands::Relay { .. }
                | Commands::Lsp
                | Commands::Watch { .. }
        )
    );
    if !is_daemon {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let msg = info.to_string();
            if msg.contains("BrokenPipe")
                || msg.contains("failed printing to stdout")
                || msg.contains("The pipe is being closed")
            {
                std::process::exit(0);
            }
            prev(info);
        }));
    }

    if let Some(Commands::Uat { action }) = cli.cmd {
        std::process::exit(cmd_uat(action));
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("ERROR failed to start async runtime: {e}");
            std::process::exit(1);
        }
    };

    match rt.block_on(Box::pin(run_cli(cli))) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("ERROR {}", e);
            std::process::exit(1);
        }
    }
}

async fn run_cli(cli: Cli) -> Result<i32> {
    if let Some(Commands::Uat { action }) = cli.cmd {
        return Ok(cmd_uat(action));
    }
    if let Some(Commands::Build {
        spec,
        dir,
        auto,
        resume,
        status,
    }) = cli.cmd
    {
        return Box::pin(cmd_build(spec, dir, auto, resume, status, cli.sovereign)).await;
    }
    if let Some(Commands::Project { action }) = cli.cmd {
        return Box::pin(cmd_project(action, cli.sovereign)).await;
    }
    if let Some(Commands::Studio {
        port,
        no_open,
        browser,
    }) = cli.cmd
    {
        let workspace = std::env::current_dir()?;
        takt_admin::run_studio_server(workspace, port, no_open, browser).await?;
        return Ok(0);
    }
    if let Some(Commands::Roast {
        dir,
        heal,
        json,
        card,
    }) = cli.cmd
    {
        return Box::pin(cmd_roast(dir, heal, json, card, cli.sovereign)).await;
    }
    if let Some(Commands::Prove {
        dir,
        heal,
        seal_only,
        json,
        card,
    }) = cli.cmd
    {
        if seal_only {
            let target_dir = match dir {
                Some(d) => d,
                None => std::env::current_dir()?,
            };
            // Consult latest recorded roast run in `.takt/studio.db` (if any); still refuses
            // when 0 checks were executed or when the latest run had >0 escapes.
            let latest_roast = takt_build::StudioDb::open(&target_dir)
                .ok()
                .and_then(|db| db.list_roast_runs("", 1).ok())
                .and_then(|mut v| v.pop())
                .filter(|r| r.attacks_ran > 0)
                .map(|r| (r.attacks_ran, r.escapes_found));
            match takt_build::seal_project_proof(&target_dir, "NOT_APPLICABLE", latest_roast) {
                Ok(receipt) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&receipt)?);
                    } else {
                        println!(
                            "SEALED {} | checks={} | key_id={} | pubkey={} | sig={}",
                            receipt.payload.project_name,
                            receipt.payload.checks_executed,
                            receipt.key_id,
                            receipt.public_key_hex,
                            &receipt.signature[..16]
                        );
                    }
                    return Ok(0);
                }
                Err(e) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "sealed": false,
                                "error": e.to_string(),
                            }))?
                        );
                    } else {
                        eprintln!("REFUSED: {e}");
                    }
                    return Ok(1);
                }
            }
        }
        return Box::pin(cmd_roast(dir, heal, json, card, cli.sovereign)).await;
    }
    if let Some(Commands::Verify {
        target,
        pubkeys,
        ci,
        pr_comment,
        json,
    }) = cli.cmd
    {
        return cmd_verify_proof(target, pubkeys, ci, pr_comment, json);
    }
    if let Some(Commands::Memory { action }) = cli.cmd {
        return cmd_memory(action);
    }
    if let Some(Commands::Cocoon { action }) = cli.cmd {
        return cmd_cocoon(action).await;
    }
    if let Some(Commands::Graph { action }) = cli.cmd {
        return cmd_graph(action);
    }
    if let Some(Commands::Decide { action }) = cli.cmd {
        return cmd_decide(action, cli.sovereign).await;
    }
    if let Some(Commands::Goal { action }) = cli.cmd {
        return cmd_goal(action, cli.sovereign).await;
    }
    if let Some(Commands::Resume {
        goal_id,
        run,
        oracle,
        json,
    }) = cli.cmd
    {
        return cmd_resume_goal(&goal_id, run, oracle, cli.sovereign, json).await;
    }
    if let Some(Commands::Cua { action }) = cli.cmd {
        return cmd_cua(action).await;
    }
    if let Some(Commands::Packs { action }) = cli.cmd {
        return cmd_packs(action);
    }
    if let Some(Commands::Demo { replay, json }) = cli.cmd {
        return cmd_demo(replay, cli.sovereign, json).await;
    }
    if let Some(Commands::EscapeBoard { json }) = cli.cmd {
        return cmd_escape_board(json);
    }

    let repo_root = std::env::current_dir()?;
    let mut cfg = TaktConfig::load_or_default(&repo_root)?;
    let policy = PolicyConfig::load_or_default(&repo_root)?;

    if cli.sovereign {
        cfg.general.sovereign = true;
        cfg.general.air_gapped = true;
    }
    if cli.vibe {
        cfg.general.default_altitude = AltitudeMode::Vibe;
    } else if cli.code {
        cfg.general.default_altitude = AltitudeMode::Code;
    }

    match cli.cmd {
        Some(Commands::Init) => {
            cmd_init(&repo_root, &mut cfg, &policy).await?;
            Ok(0)
        }
        Some(Commands::Scan) => {
            cmd_scan(&repo_root, &policy)?;
            Ok(0)
        }
        Some(Commands::Warm { oracle }) => {
            let info = EnvIntrospection::scan(&repo_root);
            let cmd = oracle.unwrap_or(info.suggested_oracle);
            let (sync_ms, verdict) = warm_shadow(&repo_root, &cmd, &policy).await?;
            if let Some(prog) = verdict.cannot_start {
                anyhow::bail!("oracle cannot start: {}", prog);
            }
            println!(
                "WARMED shadow (sync={}ms, oracle={}ms, built={}, passed={}, failed={})",
                sync_ms,
                verdict.duration_ms,
                verdict.built,
                verdict.passed_count(),
                verdict.failed_count()
            );
            Ok(0)
        }
        Some(Commands::Loop {
            file,
            goal,
            oracle,
            guard,
            contexts,
            scopes,
            ratchet,
            apply,
            bank,
            max_ticks,
            max_looks,
            max_minutes,
            patience,
            receipt,
            allow_manifest,
            plain: _,
            web,
            http_probe,
            metric,
            direction,
            target,
            escalate,
        }) => {
            let ratchet_mode = if ratchet.eq_ignore_ascii_case("net") {
                RatchetMode::Net
            } else if ratchet.eq_ignore_ascii_case("strict") {
                RatchetMode::Strict
            } else {
                eprintln!("Unknown --ratchet `{}` (use `strict` or `net`)", ratchet);
                return Ok(64);
            };
            let metric_target = metric.map(|name| MetricTarget {
                name,
                direction: if direction.eq_ignore_ascii_case("max") {
                    MetricDirection::Maximize
                } else {
                    MetricDirection::Minimize
                },
                threshold: target,
            });
            Box::pin(cmd_loop(
                repo_root,
                cfg,
                policy,
                file,
                goal,
                oracle,
                guard,
                contexts,
                scopes,
                ratchet_mode,
                apply,
                bank,
                max_ticks,
                max_looks,
                max_minutes,
                patience,
                receipt,
                allow_manifest,
                web,
                http_probe,
                metric_target,
                escalate,
                None,
            ))
            .await
        }
        Some(Commands::Climb {
            file,
            goal,
            oracle,
            guard,
            contexts,
            scopes,
            max_ticks,
            max_looks,
            max_minutes,
            patience,
            receipt,
            allow_manifest,
            plain: _,
        }) => {
            Box::pin(cmd_loop(
                repo_root,
                cfg,
                policy,
                file,
                goal,
                oracle,
                guard,
                contexts,
                scopes,
                RatchetMode::Net,
                true,
                true,
                max_ticks,
                max_looks,
                max_minutes,
                patience,
                receipt,
                allow_manifest,
                None,
                None,
                None,
                false,
                None,
            ))
            .await
        }
        Some(Commands::Undo) => {
            let restored = undo_last_applied(&repo_root)?;
            println!(
                "UNDONE run `{}` ({} file(s) restored)",
                restored.run_id,
                restored.files.len()
            );
            Ok(0)
        }
        Some(Commands::Fix {
            filter,
            oracle,
            max_ticks,
            max_minutes,
            receipt,
            plain: _,
        }) => {
            Box::pin(cmd_fix(
                repo_root,
                cfg,
                policy,
                filter,
                oracle,
                max_ticks,
                max_minutes,
                receipt,
            ))
            .await
        }
        Some(Commands::Do {
            goal,
            accept_contract,
            file,
            oracle,
            max_ticks,
            receipt,
            tui,
        }) => {
            Box::pin(cmd_do(
                repo_root,
                cfg,
                policy,
                &goal,
                accept_contract,
                file,
                oracle,
                max_ticks,
                receipt,
                tui,
            ))
            .await
        }
        Some(Commands::Watch { auto_apply }) => {
            let ctx = EngineContext {
                repo_root,
                cfg,
                policy,
                owner: "watch-daemon".into(),
                events: None,
            };
            watch_for_triggers(ctx, auto_apply).await?;
            Ok(0)
        }
        Some(Commands::Janitor { json }) => {
            cmd_janitor(&repo_root, &policy, json)?;
            Ok(0)
        }
        Some(Commands::Lsp) => {
            run_stdio_lsp(repo_root, policy).await?;
            Ok(0)
        }
        Some(Commands::CiHeal {
            file,
            run_id,
            oracle,
            run,
        }) => {
            cmd_ci_heal(repo_root, cfg, policy, file, run_id, oracle, run).await?;
            Ok(0)
        }
        Some(Commands::Scars { action }) => {
            cmd_scars(&repo_root, action)?;
            Ok(0)
        }
        Some(Commands::Rewind { target }) => {
            cmd_rewind(&repo_root, target).await?;
            Ok(0)
        }
        Some(Commands::Search { query }) => {
            cmd_search(&repo_root, &cfg, &query).await?;
            Ok(0)
        }
        Some(Commands::Pull {
            issue,
            file,
            oracle,
            run,
        }) => {
            cmd_pull(repo_root, cfg, policy, issue, file, oracle, run).await?;
            Ok(0)
        }
        Some(Commands::Pr {
            branch,
            base,
            title,
            proof,
            approve,
        }) => {
            let url = GitConnector::create_verified_pr(
                &repo_root,
                &VerifiedPrRequest {
                    branch,
                    base,
                    title,
                    oracle_proof: proof,
                    human_approved: approve,
                },
                &policy,
                cfg.general.sovereign,
            )
            .await?;
            println!("Verified PR created: {}", url);
            Ok(0)
        }
        Some(Commands::Gateway {
            bind,
            upstreams,
            team_id,
            token,
            max_tokens,
            insecure_dev,
        }) => {
            if token == "takt-sovereign-dev-token" && !insecure_dev {
                anyhow::bail!(
                    "Refusing to start gateway with built-in dev token; pass a custom --token or --insecure-dev"
                );
            }
            let (addr, _handle) = start_gateway(GatewayConfig {
                bind_addr: bind,
                upstreams: upstreams.clone(),
                teams: vec![TeamQuota {
                    team_id: team_id.clone(),
                    bearer_token: token,
                    max_tokens,
                }],
                audit_dir: repo_root,
                enforce_lan_upstreams: true,
            })
            .await?;
            println!(
                "TAKT Sovereign Team Gearbox Gateway listening on http://{} (team=`{}`, upstreams={:?})",
                addr, team_id, upstreams
            );
            tokio::signal::ctrl_c().await?;
            Ok(0)
        }
        Some(Commands::Relay { bind }) => {
            let (addr, _handle) = start_relay(&bind).await?;
            println!(
                "TAKT Sovereign Symbol Lease & Org-Wide Scar Relay listening on http://{} (Ctrl+C to stop)",
                addr
            );
            tokio::signal::ctrl_c().await?;
            Ok(0)
        }
        Some(Commands::Bench { json }) => {
            cmd_bench(&repo_root, &cfg, &policy, json).await?;
            Ok(0)
        }
        Some(Commands::Audit { verify: _ }) => {
            let rep = AuditLedger::verify_chain(&repo_root)?;
            if rep.valid {
                println!(
                    "AUDIT CHAIN VALID | entries: {} | head: {}",
                    rep.entries_checked, rep.head_hash
                );
            } else {
                anyhow::bail!(
                    "AUDIT CHAIN CORRUPTED at line {:?} (checked {} entries)",
                    rep.first_corrupt_line,
                    rep.entries_checked
                );
            }
            Ok(0)
        }
        Some(Commands::Doctor { json }) => {
            cmd_doctor(&repo_root, &cfg, &policy, json).await?;
            Ok(0)
        }
        Some(Commands::Roast { .. })
        | Some(Commands::Prove { .. })
        | Some(Commands::Verify { .. })
        | Some(Commands::Memory { .. })
        | Some(Commands::Cocoon { .. })
        | Some(Commands::Graph { .. })
        | Some(Commands::Decide { .. })
        | Some(Commands::Goal { .. })
        | Some(Commands::Resume { .. })
        | Some(Commands::Cua { .. })
        | Some(Commands::Packs { .. })
        | Some(Commands::Demo { .. })
        | Some(Commands::EscapeBoard { .. }) => unreachable!(),
        Some(Commands::Uat { action }) => Ok(cmd_uat(action)),
        Some(Commands::Build {
            spec,
            dir,
            auto,
            resume,
            status,
        }) => cmd_build(spec, dir, auto, resume, status, cli.sovereign).await,
        Some(Commands::Project { action }) => Box::pin(cmd_project(action, cli.sovereign)).await,
        Some(Commands::Model { action }) => cmd_model(&repo_root, &cfg, action).await,
        Some(Commands::Studio {
            port,
            no_open,
            browser,
        }) => {
            takt_admin::run_studio_server(repo_root, port, no_open, browser).await?;
            Ok(0)
        }
        None => {
            if !model_is_configured(&repo_root) {
                println!("TAKT_ENDPOINT=http://127.0.0.1:8080/v1");
                println!("TAKT_MODEL=<model-name>");
                return Ok(1);
            }
            if std::io::stdout().is_terminal() {
                run_tui(repo_root, cfg, policy, vec![]).await?;
                Ok(0)
            } else {
                cmd_watch_headless(repo_root, cfg, policy).await
            }
        }
    }
}

async fn cmd_init(repo_root: &Path, cfg: &mut TaktConfig, policy: &PolicyConfig) -> Result<()> {
    let discovered = discover_providers().await;
    discovered.apply_to_config(cfg);

    let created_cfg = cfg.write_default_if_missing(repo_root)?;
    let created_pol = policy.write_default_if_missing(repo_root)?;
    let scars = ScarStore::open(repo_root)?;
    let mined = if cfg.git.auto_mine_scars {
        GitConnector::mine_historical_scars(repo_root, &scars, 150)
            .await
            .unwrap_or(0)
    } else {
        0
    };
    let exported = scars.export_jsonl(&repo_root.join(".takt/scars.jsonl"))?;
    let mut audit = AuditLedger::open(repo_root)?;
    audit.record("INIT", &format!("mined_scars={}", mined))?;

    let info = EnvIntrospection::scan(repo_root);
    let graph = RepoGraph::build(repo_root, policy)?;

    println!("TAKT initialized in {}", repo_root.display());
    println!(
        "  Config:    .takt/takt.toml ({})",
        if created_cfg { "created" } else { "existing" }
    );
    println!(
        "  Policy:    .takt/policy.toml ({})",
        if created_pol { "created" } else { "existing" }
    );
    println!(
        "  Discovery: {} local runtime(s), {} cloud key env(s)",
        discovered.local_runtimes.len(),
        discovered.detected_cloud_keys.len()
    );
    println!("  Env:       {}", info.summary_line());
    println!(
        "  AST Map:   {} source files indexed in {}ms",
        graph.files.len(),
        graph.index_ms
    );
    println!(
        "  Scars:     {} mined from Git history ({} active exported to .takt/scars.jsonl)",
        mined, exported
    );
    Ok(())
}

fn cmd_scan(repo_root: &Path, policy: &PolicyConfig) -> Result<()> {
    let info = EnvIntrospection::scan(repo_root);
    let graph = RepoGraph::build(repo_root, policy)?;
    let triggers = RepoGraph::scan_triggers(repo_root, policy)?;
    let total_syms: usize = graph.files.values().map(|f| f.symbols.len()).sum();

    println!("=== TAKT Repo Scan ===");
    println!("Environment:  {}", info.summary_line());
    println!(
        "Tree-Sitter:  {} files | {} symbols | {}ms",
        graph.files.len(),
        total_syms,
        graph.index_ms
    );
    if triggers.is_empty() {
        println!("Triggers:     none found (add `// @loop: <invariant>` or `todo!()` to code)");
    } else {
        println!("Triggers ({}):", triggers.len());
        for t in triggers {
            println!(
                "  [{:?}] {}:L{} ({}) -> {}",
                t.kind,
                t.rel_path,
                t.line,
                t.symbol.as_deref().unwrap_or("module"),
                t.goal
            );
        }
    }
    Ok(())
}

fn cmd_janitor(repo_root: &Path, policy: &PolicyConfig, as_json: bool) -> Result<()> {
    let proposals = scan_janitor_proposals(repo_root, policy)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&proposals)?);
        return Ok(());
    }
    println!(
        "=== TAKT Background Janitor ({} finding(s), 0 LLM tokens) ===",
        proposals.len()
    );
    for p in proposals {
        println!(
            "  [{:?} | {}] {}:L{} — {}",
            p.severity, p.category, p.rel_path, p.line, p.summary
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_loop(
    repo_root: PathBuf,
    cfg: TaktConfig,
    policy: PolicyConfig,
    file: String,
    goal: String,
    oracle: Option<String>,
    guard: Option<String>,
    contexts: Vec<String>,
    scopes: Vec<String>,
    ratchet: RatchetMode,
    apply: bool,
    bank: bool,
    max_ticks: usize,
    max_looks: usize,
    max_minutes: Option<u64>,
    patience: usize,
    receipt: Option<String>,
    allow_manifest: bool,
    web: Option<String>,
    http_probe: Option<String>,
    metric_target: Option<MetricTarget>,
    escalate: bool,
    contract_meta: Option<ContractMeta>,
) -> Result<i32> {
    let rel_file = PolicyGate::normalize_repo_rel(&repo_root, &file)?;
    let info = EnvIntrospection::scan(&repo_root);
    let oracle_cmd = oracle.unwrap_or(info.suggested_oracle);
    let mut contract = LoopContract::new(
        format!("run-{}", chrono::Utc::now().timestamp_millis()),
        rel_file,
        goal,
        oracle_cmd,
    );
    contract.guard_cmd = guard;
    contract.pinned_contexts = contexts;
    contract.editable_scopes = scopes;
    contract.ratchet = ratchet;
    contract.bank = bank;
    contract.allow_manifest = allow_manifest;
    contract.patience = patience.max(1);
    contract.max_minutes = max_minutes;
    contract.max_ticks = if max_ticks == 0 && max_minutes.is_none() {
        6
    } else {
        max_ticks
    };
    contract.max_looks = max_looks;
    contract.receipt_path = receipt;
    contract.web_query = web;
    contract.http_probe_url = http_probe;
    contract.metric_target = metric_target;
    contract.force_escalate = escalate;
    contract.contract_meta = contract_meta;

    let (tx, mut rx) = broadcast::channel::<takt_core::LoopEvent>(128);
    let printer = tokio::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            if ev.phase == takt_core::LoopPhase::AlreadyGreen {
                continue;
            }
            if ev.tick == 0 {
                println!("{}", ev.message);
            } else if ev.max_ticks > 0 {
                println!("[t{}/{}] {}", ev.tick, ev.max_ticks, ev.message);
            } else {
                println!("[t{}] {}", ev.tick, ev.message);
            }
        }
    });

    let ctx = EngineContext {
        repo_root: repo_root.clone(),
        cfg,
        policy,
        owner: "cli-loop".into(),
        events: Some(tx),
    };

    let res = run_loop(&ctx, contract).await?;
    drop(ctx);
    let _ = printer.await;

    match res.outcome {
        LoopOutcome::AlreadyGreen => {
            println!("ALREADY GREEN");
            Ok(3)
        }
        LoopOutcome::Green => {
            if (apply || bank) && !res.winning_files.is_empty() {
                apply_winning_files_checked(
                    &repo_root,
                    &res.contract_id,
                    &res.winning_files,
                    &res.expected_repo_hashes,
                )
                .await?;
            }
            if res.receipt.set_aside.is_empty() {
                println!(
                    "CONVERGED in {} tick(s) | {}ms | {} file(s) | frozen={}",
                    res.ticks,
                    res.receipt.elapsed_ms,
                    res.receipt.files_changed.len(),
                    &res.receipt.frozen_digest[..12.min(res.receipt.frozen_digest.len())]
                );
            } else {
                println!(
                    "CONVERGED in {} tick(s) | {}ms | {} file(s) | {} set aside | frozen={}",
                    res.ticks,
                    res.receipt.elapsed_ms,
                    res.receipt.files_changed.len(),
                    res.receipt.set_aside.len(),
                    &res.receipt.frozen_digest[..12.min(res.receipt.frozen_digest.len())]
                );
            }
            Ok(0)
        }
        LoopOutcome::NotConverged => {
            let fixed = res
                .receipt
                .failing_before
                .saturating_sub(res.receipt.failing_after);
            if !bank && fixed > 0 {
                println!(
                    "PARTIAL: {} of {} fixed in the shadow workspace",
                    fixed, res.receipt.failing_before
                );
            }
            if let Some(ref reason) = res.stuck_reason {
                println!("NOT CONVERGED after {} tick(s) ({})", res.ticks, reason);
            } else {
                println!(
                    "NOT CONVERGED after {} tick(s) ({} failing)",
                    res.ticks, res.receipt.failing_after
                );
            }
            Ok(2)
        }
    }
}

fn model_is_configured(repo_root: &Path) -> bool {
    if repo_root.join(".takt").join("takt.toml").exists() {
        return true;
    }
    if takt_core::takt_home_dir().join("takt.toml").exists() {
        return true;
    }
    let has_ep = std::env::var("TAKT_ENDPOINT")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let has_model = std::env::var("TAKT_MODEL")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    has_ep && has_model
}

fn pick_editable_file_for_failures(
    repo_root: &Path,
    verdict: &takt_oracle::ParsedOracleVerdict,
    policy: &PolicyConfig,
) -> Result<String> {
    let graph = RepoGraph::build(repo_root, policy)?;
    let mut candidates: Vec<String> = graph
        .files
        .keys()
        .filter(|rel| {
            !rel.starts_with("tests/")
                && !rel.contains("/tests/")
                && (rel.starts_with("src/") || rel.contains("/src/"))
        })
        .cloned()
        .collect();
    candidates.sort();

    // 1. Direct path mention in oracle diagnostics
    let combined_lower = verdict.raw_output.replace('\\', "/");
    for rel in &candidates {
        if combined_lower.contains(rel.as_str()) {
            return Ok(rel.clone());
        }
    }

    // 2. Score by symbol overlap with failing tests & failure output
    let mut ref_text = String::new();
    for t in &verdict.failed_tests {
        ref_text.push_str(t);
        ref_text.push(' ');
    }
    for s in verdict.failure_sections.values() {
        ref_text.push_str(s);
        ref_text.push('\n');
    }
    let tokens: std::collections::HashSet<&str> = ref_text
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| w.len() >= 3)
        .collect();

    let mut best: Option<(usize, String)> = None;
    for rel in &candidates {
        let mut score = 0usize;
        if let Some(node) = graph.files.get(rel) {
            for sym in &node.symbols {
                if tokens.contains(sym.name.as_str()) {
                    score += 10;
                }
            }
        }
        if rel == "src/lib.rs" {
            score += 2;
        } else if rel == "src/main.rs" {
            score += 1;
        }
        if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
            best = Some((score, rel.clone()));
        }
    }

    if let Some((_, path)) = best {
        return Ok(path);
    }
    if repo_root.join("src/lib.rs").exists() {
        return Ok("src/lib.rs".into());
    }
    if repo_root.join("src/main.rs").exists() {
        return Ok("src/main.rs".into());
    }
    anyhow::bail!(
        "Could not automatically determine an editable source file; pass --file explicitly"
    )
}

#[allow(clippy::too_many_arguments)]
async fn cmd_fix(
    repo_root: PathBuf,
    cfg: TaktConfig,
    policy: PolicyConfig,
    filter: Option<String>,
    oracle: Option<String>,
    max_ticks: usize,
    max_minutes: Option<u64>,
    receipt: Option<String>,
) -> Result<i32> {
    let info = EnvIntrospection::scan(&repo_root);
    let base_oracle = oracle.unwrap_or(info.suggested_oracle);
    let (oracle_cmd, guard_cmd) = match filter {
        Some(ref flt) if !flt.trim().is_empty() => (
            format!("{} {}", base_oracle, flt.trim()),
            Some(base_oracle.clone()),
        ),
        _ => (base_oracle, None),
    };

    let (_sync_ms, verdict) = warm_shadow(&repo_root, &oracle_cmd, &policy).await?;
    if let Some(prog) = verdict.cannot_start {
        anyhow::bail!("oracle cannot start: {}", prog);
    }
    if verdict.is_green() {
        println!("ALREADY GREEN");
        return Ok(3);
    }

    let target_file = pick_editable_file_for_failures(&repo_root, &verdict, &policy)?;
    let goal = match filter {
        Some(flt) => format!(
            "Fix the failing tests matching `{}` without breaking other tests.",
            flt
        ),
        None => "Make the failing tests pass without changing behaviour that other tests rely on."
            .into(),
    };

    cmd_loop(
        repo_root,
        cfg,
        policy,
        target_file,
        goal,
        Some(oracle_cmd),
        guard_cmd,
        vec![],
        vec![],
        RatchetMode::Strict,
        true,
        false,
        max_ticks,
        12,
        max_minutes,
        3,
        receipt,
        false,
        None,
        None,
        None,
        false,
        None,
    )
    .await
}

async fn cmd_watch_headless(
    repo_root: PathBuf,
    cfg: TaktConfig,
    policy: PolicyConfig,
) -> Result<i32> {
    let info = EnvIntrospection::scan(&repo_root);
    let oracle_cmd = info.suggested_oracle;
    let (_sync_ms, verdict) = warm_shadow(&repo_root, &oracle_cmd, &policy).await?;
    if let Some(prog) = verdict.cannot_start {
        anyhow::bail!("oracle cannot start: {}", prog);
    }
    if verdict.is_green() {
        println!("GREEN ({} passed)", verdict.passed_count());
        return Ok(0);
    }
    println!("RED({})", verdict.failed_count());
    for t in verdict.failed_tests.iter().take(10) {
        println!("  - {}", t);
    }
    let target_file = pick_editable_file_for_failures(&repo_root, &verdict, &policy)?;
    cmd_loop(
        repo_root,
        cfg,
        policy,
        target_file,
        "Make the failing tests pass without changing behaviour that other tests rely on.".into(),
        Some(oracle_cmd),
        None,
        vec![],
        vec![],
        RatchetMode::Strict,
        false,
        false,
        4,
        12,
        None,
        3,
        None,
        false,
        None,
        None,
        None,
        false,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn cmd_do(
    repo_root: PathBuf,
    mut cfg: TaktConfig,
    policy: PolicyConfig,
    goal: &str,
    accept_contract: bool,
    file: Option<String>,
    oracle: Option<String>,
    max_ticks: usize,
    receipt: Option<String>,
    launch_tui: bool,
) -> Result<i32> {
    let info = EnvIntrospection::scan(&repo_root);
    let mut router = GearboxRouter::open_persistent(&repo_root, cfg.clone());
    if launch_tui {
        let cards = router.decompose_vibe_impulse(goal, &info).await;
        cfg.general.default_altitude = AltitudeMode::Vibe;
        run_tui(repo_root, cfg, policy, cards).await?;
        return Ok(0);
    }

    let target_file = match file {
        Some(f) => PolicyGate::normalize_repo_rel(&repo_root, &f)?,
        None if repo_root.join("src/lib.rs").exists() => "src/lib.rs".into(),
        None if repo_root.join("src/main.rs").exists() => "src/main.rs".into(),
        None => anyhow::bail!("Could not find src/lib.rs or src/main.rs; pass --file"),
    };
    let target_src = std::fs::read_to_string(repo_root.join(&target_file)).unwrap_or_default();
    let cargo_toml = std::fs::read_to_string(repo_root.join("Cargo.toml")).unwrap_or_default();
    let slug: String = goal
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('_')
        .chars()
        .take(28)
        .collect();
    let stem = format!("contract_{}", if slug.is_empty() { "goal" } else { &slug });
    let test_rel = format!("tests/{}.rs", stem);

    let sys = "You draft a single concise, standalone Rust integration test file (`tests/<name>.rs`) \
               that specifies the requested goal and FAILS against the current implementation. \
               Reply with ONLY one fenced ```rust code block containing the complete test file. No prose.";
    let usr = format!(
        "## Cargo.toml\n```toml\n{}\n```\n\n## Current `{}`\n```rust\n{}\n```\n\n## Goal\n{}\n\nWrite `{}`.",
        cargo_toml.trim(),
        target_file,
        target_src.trim(),
        goal,
        test_rel
    );
    let resp = router
        .send_messages(
            Gear::G1Local,
            &[ChatMessage::system(sys), ChatMessage::user(usr)],
            4096,
            0.2,
            None,
        )
        .await?;
    let test_code = extract_first_fenced_block(&resp.content)
        .unwrap_or_else(|| resp.content.trim().to_string());
    if test_code.trim().is_empty() {
        anyhow::bail!("Model returned an empty contract test");
    }

    if !accept_contract {
        println!("PROPOSED CONTRACT TEST: {}", test_rel);
        println!("```rust\n{}\n```", test_code.trim_end());
        println!(
            "Not written or executed. Re-run with --accept-contract to freeze this test and run the loop."
        );
        return Ok(0);
    }

    let test_abs = repo_root.join(&test_rel);
    if let Some(parent) = test_abs.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&test_abs, format!("{}\n", test_code.trim_end()))?;

    let oracle_cmd = oracle.unwrap_or_else(|| format!("cargo test --test {}", stem));
    let meta = ContractMeta {
        test_file: test_rel,
        reviewed_by_human: false,
    };

    cmd_loop(
        repo_root,
        cfg,
        policy,
        target_file,
        goal.to_string(),
        Some(oracle_cmd),
        Some("cargo test".into()),
        vec![],
        vec![],
        RatchetMode::Strict,
        true,
        false,
        max_ticks,
        12,
        None,
        3,
        receipt,
        false,
        None,
        None,
        None,
        false,
        Some(meta),
    )
    .await
}

fn extract_first_fenced_block(raw: &str) -> Option<String> {
    let norm = raw.replace("\r\n", "\n");
    let start = norm.find("```")?;
    let after = &norm[start + 3..];
    let body_start = after.find('\n').map(|i| i + 1)?;
    let body = &after[body_start..];
    let end = body.find("```")?;
    Some(body[..end].to_string())
}

async fn cmd_ci_heal(
    repo_root: PathBuf,
    cfg: TaktConfig,
    policy: PolicyConfig,
    file: String,
    run_id: Option<u64>,
    oracle: Option<String>,
    run_now: bool,
) -> Result<()> {
    let info = EnvIntrospection::scan(&repo_root);
    let oracle_cmd = oracle.unwrap_or(info.suggested_oracle);
    let contract = GitConnector::pull_ci_failure_to_contract(
        &repo_root,
        run_id,
        &file,
        &oracle_cmd,
        cfg.general.sovereign,
    )
    .await?;

    println!("Pulled sanitized CI failure contract:");
    println!("  ID:     {}", contract.id);
    println!("  Target: {}", contract.target_file);
    println!("  Goal:   {}", contract.goal);

    if run_now {
        let ctx = EngineContext {
            repo_root,
            cfg,
            policy,
            owner: "ci-heal".into(),
            events: None,
        };
        let res = run_loop(&ctx, contract).await?;
        println!(
            "CI-Heal outcome={:?} ticks={} gear={:?}",
            res.outcome, res.ticks, res.winning_gear
        );
    }
    Ok(())
}

fn cmd_scars(repo_root: &Path, action: ScarCommands) -> Result<()> {
    let store = ScarStore::open(repo_root)?;
    let jsonl_path = repo_root.join(".takt/scars.jsonl");
    match action {
        ScarCommands::List => {
            let list = store.list_all_active(50)?;
            if list.is_empty() {
                println!("No active scars in .takt/scars.db");
            } else {
                for s in list {
                    println!(
                        "[{} | {}x | conf={:.2} | {}] {} -> {}",
                        &s.id[..8.min(s.id.len())],
                        s.hits,
                        s.confidence,
                        s.source,
                        s.symbol_scope,
                        s.lesson
                    );
                }
            }
        }
        ScarCommands::Add { scope, lesson } => {
            let sig = ScarStore::hash_error(&scope, &lesson);
            let id = store.record_scar(&scope, &sig, &lesson, "human_reject")?;
            println!("Recorded permanent scar {} on {}", id, scope);
        }
        ScarCommands::Export => {
            let n = store.export_jsonl(&jsonl_path)?;
            println!("Exported {} active scars to {}", n, jsonl_path.display());
        }
        ScarCommands::Import => {
            let n = store.import_jsonl(&jsonl_path)?;
            println!("Imported {} scars from {}", n, jsonl_path.display());
        }
        ScarCommands::Supersede { id } => {
            let n = store.supersede_scar(&id)?;
            println!("Superseded {} scar(s) matching id {}", n, id);
        }
    }
    Ok(())
}

async fn cmd_rewind(repo_root: &Path, target: Option<String>) -> Result<()> {
    match target {
        None => {
            if repo_root.join(".takt").join("undo").is_dir() {
                let restored = undo_last_applied(repo_root)?;
                println!(
                    "UNDONE run `{}` ({} file(s) restored)",
                    restored.run_id,
                    restored.files.len()
                );
                return Ok(());
            }
            let cps = GitConnector::list_shadow_checkpoints(repo_root).await?;
            if cps.is_empty() {
                println!("No Shadow Ref checkpoints found under refs/takt/checkpoints/*");
            } else {
                for cp in cps {
                    println!("  {}  ({})", cp.ref_name, &cp.sha[..10.min(cp.sha.len())]);
                }
            }
        }
        Some(ref_or_sha) => {
            GitConnector::rewind_to_checkpoint(repo_root, &ref_or_sha).await?;
            println!("Rewound workspace to Shadow Checkpoint {}", ref_or_sha);
        }
    }
    Ok(())
}

async fn cmd_search(repo_root: &Path, cfg: &TaktConfig, query: &str) -> Result<()> {
    let facts = search_and_distill(repo_root, cfg, query).await?;
    if facts.is_empty() {
        println!(
            "No allowed Fact Capsules returned (check sovereign lock / allowed_domains / network)."
        );
    } else {
        for f in facts {
            println!(
                "[{} | cached={} | stripped_inj={}] {}",
                f.url, f.cached, f.stripped_injections, f.title
            );
            println!("  {}\n", f.summary);
        }
    }
    Ok(())
}

async fn cmd_pull(
    repo_root: PathBuf,
    cfg: TaktConfig,
    policy: PolicyConfig,
    issue: u64,
    file: String,
    oracle: Option<String>,
    run: bool,
) -> Result<()> {
    let info = EnvIntrospection::scan(&repo_root);
    let oracle_cmd = oracle.unwrap_or(info.suggested_oracle);
    let contract = GitConnector::pull_issue_to_contract(
        &repo_root,
        issue,
        &file,
        &oracle_cmd,
        cfg.general.sovereign,
    )
    .await?;

    println!("Pulled sanitized contract from issue #{}:", issue);
    println!("  Target: {}", contract.target_file);
    println!("  Oracle: {}", contract.oracle_cmd);
    println!("  Goal:   {}", contract.goal);

    if run {
        let ctx = EngineContext {
            repo_root,
            cfg,
            policy,
            owner: "cli-pull".into(),
            events: None,
        };
        let res = run_loop(&ctx, contract).await?;
        println!(
            "Outcome={:?} ticks={} gear={:?}",
            res.outcome, res.ticks, res.winning_gear
        );
    }
    Ok(())
}

async fn cmd_bench(
    repo_root: &PathBuf,
    cfg: &TaktConfig,
    policy: &PolicyConfig,
    as_json: bool,
) -> Result<()> {
    let mut gov = ThermalGovernor::new(
        cfg.general.thermal_cpu_ceiling,
        cfg.general.max_parallel_races,
    );
    let hw = gov.sample();
    let graph = RepoGraph::build(repo_root, policy)?;
    let total_symbols: usize = graph.files.values().map(|f| f.symbols.len()).sum();

    let sample_target = graph
        .files
        .keys()
        .next()
        .cloned()
        .unwrap_or_else(|| "src/main.rs".into());
    let cap_t0 = std::time::Instant::now();
    let capsule = build_surgical_capsule(
        &graph,
        &CapsuleRequest {
            repo_root,
            target_rel_path: &sample_target,
            contract_goal: "Optimize hot loop with zero allocations",
            prior_delta: None,
            compressed_oracle: Some("error[E0308]: mismatched types"),
            scars: &[],
            playbooks: &[],
            web_facts: &[],
            max_tokens: cfg.gearbox.capsule_token_budget,
            policy,
        },
    )?;
    let capsule_us = cap_t0.elapsed().as_micros();
    let reduction_pct = if capsule.raw_repo_tokens_estimate > 0 {
        (capsule.tokens_saved_estimate as f64 / capsule.raw_repo_tokens_estimate as f64) * 100.0
    } else {
        0.0
    };

    let ast_bad = verify_syntax(
        std::path::Path::new("bench.rs"),
        "pub fn broken(a: i32 -> i32 { a + }",
    );

    let sb = CoWSandbox::spawn(repo_root, "takt-bench-sb", policy).await?;
    let sb_spawn_ms = sb.spawn_ms;
    let sb_strategy = sb.strategy;
    let sb_run = sb.run_command("cargo --version", policy).await?;
    sb.cleanup().await;

    let scars = ScarStore::open(repo_root)?;
    let scar_t0 = std::time::Instant::now();
    let _ = scars.query_relevant(&sample_target, Some("timeout lock"), 5)?;
    let scar_query_us = scar_t0.elapsed().as_micros();

    let exe_mb = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len() as f64 / (1024.0 * 1024.0))
        .unwrap_or(0.0);

    let report = serde_json::json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "binary_size_mb": (exe_mb * 100.0).round() / 100.0,
        "process_ram_mb": (hw.process_ram_mb * 10.0).round() / 10.0,
        "tree_sitter_files": graph.files.len(),
        "tree_sitter_symbols": total_symbols,
        "tree_sitter_index_ms": graph.index_ms,
        "raw_repo_tokens_est": capsule.raw_repo_tokens_estimate,
        "surgical_capsule_tokens": capsule.approx_tokens,
        "token_reduction_pct": (reduction_pct * 10.0).round() / 10.0,
        "capsule_build_us": capsule_us,
        "ast_failfast_us": ast_bad.parse_us,
        "sandbox_strategy": sb_strategy,
        "sandbox_spawn_ms": sb_spawn_ms,
        "sandbox_oracle_ms": sb_run.duration_ms,
        "scar_fts5_query_us": scar_query_us,
    });

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== TAKT Harness Benchmark ===");
        println!(
            "Platform:               {} / {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        println!("Binary Size:            {:.2} MB", exe_mb);
        println!("Live Process RAM:       {:.1} MB", hw.process_ram_mb);
        println!(
            "Tree-Sitter Indexing:   {} files | {} symbols in {} ms",
            graph.files.len(),
            total_symbols,
            graph.index_ms
        );
        println!(
            "Capsule Ratio:          {} tok vs {} raw repo tok ({:.1}% reduction in {} µs)",
            capsule.approx_tokens, capsule.raw_repo_tokens_estimate, reduction_pct, capsule_us
        );
        println!(
            "Stage-1 AST Fail-Fast:  {} µs (0 subprocesses)",
            ast_bad.parse_us
        );
        println!(
            "Workspace ({}):          spawn {} ms | oracle {} ms",
            sb_strategy, sb_spawn_ms, sb_run.duration_ms
        );
        println!("SQLite FTS5 Scar Query: {} µs", scar_query_us);
    }
    Ok(())
}

async fn cmd_doctor(
    repo_root: &Path,
    cfg: &TaktConfig,
    policy: &PolicyConfig,
    as_json: bool,
) -> Result<()> {
    let mut gov = ThermalGovernor::new(
        cfg.general.thermal_cpu_ceiling,
        cfg.general.max_parallel_races,
    );
    let hw = gov.sample();
    let info = EnvIntrospection::scan(repo_root);
    let graph = RepoGraph::build(repo_root, policy)?;
    let audit = AuditLedger::verify_chain(repo_root)?;
    let forge = GitConnector::detect_forge(repo_root).await;
    let discovered = discover_providers().await;
    let machine = takt_admin::studio::doctor_hardware_report(repo_root);

    if as_json {
        let payload = serde_json::json!({
            "machine": machine,
            "footprint": {
                "process_ram_mb": hw.process_ram_mb,
                "cpu_usage_pct": hw.cpu_usage_pct,
            },
            "sovereign": cfg.general.sovereign,
            "gear1_local": {
                "model": cfg.gearbox.gear1_local.model,
                "endpoint": cfg.gearbox.gear1_local.endpoint,
            },
            "auto_discovery": {
                "local_runtimes": discovered.local_runtimes.iter().map(|rt| serde_json::json!({
                    "label": rt.label,
                    "endpoint": rt.endpoint,
                    "recommended_model": rt.recommended_model,
                    "model_count": rt.models.len(),
                })).collect::<Vec<_>>(),
                "detected_cloud_keys": discovered.detected_cloud_keys,
            },
            "introspection": info.summary_line(),
            "tree_sitter": {
                "files": graph.files.len(),
                "index_ms": graph.index_ms,
            },
            "audit": {
                "valid": audit.valid,
                "entries_checked": audit.entries_checked,
            },
            "git_forge": forge.map(|f| format!("{:?} ({}/{})", f.kind, f.owner, f.repo)),
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!("=== TAKT Doctor ===");
    println!(
        "OS / Arch:       {} / {} ({} cores, {} MB / {} MB RAM free)",
        std::env::consts::OS,
        std::env::consts::ARCH,
        machine["cpu_cores"],
        machine["ram_available_mb"],
        machine["ram_total_mb"]
    );
    if let Some(gpus) = machine["gpus"].as_array()
        && !gpus.is_empty()
    {
        for g in gpus {
            println!(
                "GPU:             {} ({} MB free / {} MB VRAM)",
                g["name"].as_str().unwrap_or("GPU"),
                g["vram_free_mb"],
                g["vram_total_mb"]
            );
        }
    }
    println!(
        "Browser CDP:     {} ({})",
        machine["browser"]["verdict"].as_str().unwrap_or("UNKNOWN"),
        machine["browser"]["path"]
            .as_str()
            .unwrap_or("not installed")
    );
    println!(
        "Footprint:       RAM {:.1} MB | CPU {:.1}%",
        hw.process_ram_mb, hw.cpu_usage_pct
    );
    println!("Sovereign Mode:  {}", cfg.general.sovereign);
    println!(
        "Gear 1 Local:    {} ({})",
        cfg.gearbox.gear1_local.model, cfg.gearbox.gear1_local.endpoint
    );
    println!(
        "Auto-Discovery:  {} local runtime(s), {} cloud key env(s)",
        discovered.local_runtimes.len(),
        discovered.detected_cloud_keys.len()
    );
    for rt in &discovered.local_runtimes {
        println!(
            "  • {} @ {} (recommended: {}, {} models)",
            rt.label,
            rt.endpoint,
            rt.recommended_model,
            rt.models.len()
        );
    }
    println!("Introspection:   {}", info.summary_line());
    println!(
        "Tree-Sitter:     {} files indexed in {}ms",
        graph.files.len(),
        graph.index_ms
    );
    println!(
        "BLAKE3 Audit:    {} ({} entries)",
        if audit.valid { "VALID" } else { "CORRUPTED" },
        audit.entries_checked
    );
    println!(
        "Git Forge:       {}",
        forge
            .map(|f| format!("{:?} ({}/{})", f.kind, f.owner, f.repo))
            .unwrap_or_else(|| "none detected".into())
    );
    Ok(())
}

async fn cmd_roast(
    dir: Option<PathBuf>,
    heal: bool,
    as_json: bool,
    card_out: Option<PathBuf>,
    sovereign: bool,
) -> Result<i32> {
    let target_dir = dir.unwrap_or(std::env::current_dir()?);
    let mut cfg = TaktConfig::load_or_default(&target_dir)?;
    if sovereign {
        cfg.general.sovereign = true;
        cfg.general.air_gapped = true;
    }
    let rep = if heal {
        takt_build::heal_roast_escapes(
            &target_dir,
            &cfg,
            4,
            |ev| {
                if !as_json {
                    eprintln!("[{}] {}", ev.stage, ev.message);
                }
            },
            |_| {},
        )
        .await?
    } else {
        let td = target_dir.clone();
        tokio::task::spawn_blocking(move || {
            takt_build::roast_directory(
                &td,
                |ev| {
                    if !as_json {
                        eprintln!("[{}] {}", ev.stage, ev.message);
                    }
                },
                |_| {},
            )
        })
        .await??
    };

    if let Some(card_path) = card_out {
        let svg = takt_admin::studio::build_roast_autopsy_card(
            &rep.project_name,
            &rep.stack,
            rep.attacks_ran,
            rep.escapes_found,
            rep.healed,
            &rep.highlights,
            rep.proof_hash.as_deref(),
        );
        if let Some(parent) = card_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&card_path, svg.as_bytes())?;
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "\n=== TAKT Roast Autopsy: {} ({}) ===",
            rep.project_name, rep.stack
        );
        println!(
            "Attacks ran:     {} | Escapes found: {} | Browser CDP: {}",
            rep.attacks_ran, rep.escapes_found, rep.browser_verdict
        );
        if let Some(ref w) = rep.browser_warning {
            println!("Warning:         {w}");
        }
        for h in &rep.highlights {
            println!("  • {h}");
        }
        if let Some(ref h) = rep.proof_hash {
            println!("BLAKE3 Proof:    {h}");
        } else {
            println!("Run `takt roast --heal` to auto-heal every escape and seal a BLAKE3 proof.");
        }
    }

    Ok(if rep.escapes_found == 0 { 0 } else { 2 })
}

fn cmd_verify_proof(
    target: Option<PathBuf>,
    pubkeys: Vec<String>,
    ci: bool,
    pr_comment: bool,
    as_json: bool,
) -> Result<i32> {
    let path = match target {
        Some(p) => p,
        None => std::env::current_dir()?,
    };
    let opts = takt_build::ProofVerifyOptions {
        trusted_pubkeys: pubkeys,
        require_trusted_signer: ci,
    };
    let res = takt_build::verify_project_proof_with_options(&path, &opts)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else if pr_comment {
        println!("{}", takt_build::format_pr_proof_comment(&res));
    } else if res.valid {
        println!(
            "VERIFIED ({}) | checks={} | key_id={} | pubkey={} | guards_verified={} | source_tree=OK | project_json=OK",
            res.project_name,
            res.checks_executed,
            res.key_id,
            &res.public_key_hex[..res.public_key_hex.len().min(16)],
            res.guards_verified
        );
    } else {
        println!("INVALID ({}) — {}", res.project_name, res.receipt_path);
        for r in &res.reasons {
            println!("  ! {r}");
        }
    }
    Ok(if res.valid { 0 } else { 1 })
}

fn cmd_memory(action: MemoryCommands) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let hub = takt_memory::SovereignMemoryHub::open(&cwd)?;
    let proj_id = cwd
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace")
        .to_string();
    let ws_id = cwd.to_string_lossy().to_string();

    match action {
        MemoryCommands::Stats { json } => {
            let ps = hub.project_store.stats()?;
            let pers = hub.personal_store.stats()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "project": ps,
                        "personal": pers,
                    }))?
                );
            } else {
                println!(
                    "Project .mind:  active={} superseded={} quarantined={} relations={}",
                    ps.active_frames,
                    ps.superseded_frames,
                    ps.quarantined_frames,
                    ps.active_relations
                );
                println!(
                    "Personal .mind: active={} superseded={} quarantined={} relations={}",
                    pers.active_frames,
                    pers.superseded_frames,
                    pers.quarantined_frames,
                    pers.active_relations
                );
            }
            Ok(0)
        }
        MemoryCommands::Search {
            query,
            trust_group,
            limit,
            json,
        } => {
            let hits = hub.recall(
                &query,
                &proj_id,
                &ws_id,
                trust_group.as_deref(),
                takt_memory::EgressCeiling::LocalOnly,
                limit,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else if hits.is_empty() {
                println!("No matching sovereign memory frames.");
            } else {
                for h in &hits {
                    println!(
                        "[{}] ({} · {} · score={:.4}) {}",
                        h.frame.id,
                        h.frame.scope.to_key(),
                        h.frame.kind.as_str(),
                        h.final_score,
                        h.frame.content
                    );
                }
            }
            Ok(0)
        }
        MemoryCommands::Add {
            content,
            scope,
            kind,
            trust_group,
            egress,
        } => {
            let mem_scope = match scope.to_ascii_lowercase().as_str() {
                "personal" => takt_memory::MemoryScope::Personal,
                "private" => takt_memory::MemoryScope::Private,
                "workspace" => takt_memory::MemoryScope::Workspace(ws_id),
                _ => takt_memory::MemoryScope::Project(proj_id),
            };
            let saved = hub.commit(takt_memory::NewFrame {
                scope: mem_scope,
                trust_group,
                gop_key: kind.clone(),
                frame_type: takt_memory::FrameType::IFrame,
                kind: takt_memory::FrameKind::parse(&kind),
                subject: String::new(),
                content,
                base_frame_id: None,
                provenance: takt_memory::Provenance::UserDirect,
                egress_ceiling: takt_memory::EgressCeiling::parse(&egress),
                importance: 0.85,
                valid_from: None,
            })?;
            println!(
                "Committed {} [{} · {}] (secrets_redacted={})",
                saved.id,
                saved.scope.to_key(),
                saved.egress_ceiling.as_str(),
                saved.secrets_redacted
            );
            Ok(0)
        }
        MemoryCommands::Forget { id } => {
            let n = hub.project_store.forget(&id).unwrap_or(0)
                + hub.personal_store.forget(&id).unwrap_or(0);
            println!("Forgotten {n} frame(s) matching `{id}`.");
            Ok(if n > 0 { 0 } else { 1 })
        }
        MemoryCommands::Export {
            out,
            passphrase,
            include_private,
            trust_group,
            json,
        } => {
            let rep = takt_memory::export_encrypted_mind_archive(
                &hub,
                &out,
                &passphrase,
                &takt_memory::PortableExportOptions {
                    include_private,
                    trust_group,
                    limit_per_store: 0,
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Exported {} frame(s) (private_skipped={}) -> {} ({} bytes, BLAKE3={})",
                    rep.frames_exported,
                    rep.private_frames_skipped,
                    rep.archive_path,
                    rep.bytes_written,
                    &rep.archive_blake3[..16]
                );
            }
            Ok(0)
        }
        MemoryCommands::Import {
            archive,
            passphrase,
            allow_private,
            json,
        } => {
            let rep = takt_memory::import_encrypted_mind_archive(
                &hub,
                &archive,
                &passphrase,
                allow_private,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Imported {} frame(s) (local_only_preserved={}, private_skipped={}, mac_verified={})",
                    rep.frames_imported,
                    rep.local_only_preserved,
                    rep.private_frames_skipped,
                    rep.mac_verified
                );
            }
            Ok(0)
        }
    }
}

fn cmd_packs(action: PackCommands) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    match action {
        PackCommands::List { json } => {
            let packs = takt_build::list_builtin_scar_packs();
            if json {
                println!("{}", serde_json::to_string_pretty(&packs)?);
            } else {
                for p in packs {
                    println!(
                        "{:<22}  {} rules  [{}]  {}",
                        p.id,
                        p.rules.len(),
                        p.stack_tags.join(", "),
                        p.name
                    );
                }
            }
            Ok(0)
        }
        PackCommands::Install {
            id,
            trust_group,
            json,
        } => {
            let rep = takt_build::install_scar_pack(&cwd, &id, trust_group.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Installed Guard Pack `{}` ({} rules, {} .mind scar frames, BLAKE3={})",
                    rep.pack_id,
                    rep.rules_installed,
                    rep.memory_frames_committed,
                    &rep.pack_blake3[..16]
                );
            }
            Ok(0)
        }
        PackCommands::Export {
            out,
            id,
            name,
            json,
        } => {
            let pack = takt_build::export_anonymized_scar_pack(&cwd, &id, &name, &out)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&pack)?);
            } else {
                println!(
                    "Exported anonymized Scar Pack `{}` ({} rules, 0 raw source code, BLAKE3={}) -> {}",
                    pack.id,
                    pack.rules.len(),
                    &pack.pack_blake3[..16],
                    out.display()
                );
            }
            Ok(0)
        }
    }
}

async fn cmd_demo(replay: bool, force_sovereign: bool, as_json: bool) -> Result<i32> {
    let rep = if replay {
        takt_build::run_zero_key_interactive_demo()?
    } else {
        let cwd = std::env::current_dir()?;
        let mut cfg = TaktConfig::load_or_default(&cwd).unwrap_or_default();
        if force_sovereign {
            cfg.general.sovereign = true;
        }
        takt_build::run_live_model_demo(&cfg).await?
    };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        if rep.is_replay {
            println!("=== TAKT Demo [SCRIPTED REPLAY — No LLM Call] ===");
        } else {
            println!(
                "=== TAKT Live Model Demo ({}) ===",
                rep.model_used.as_deref().unwrap_or("configured-model")
            );
        }
        println!("{}", rep.tagline);
        for b in &rep.timeline {
            println!("  [{}] {}: {}", b.status.to_uppercase(), b.step, b.detail);
        }
        println!(
            "Result: {} -> {} escapes in {} ms | Signed TAKT_PROOF.json verified={}",
            rep.before_escapes, rep.after_escapes, rep.elapsed_ms, rep.proof_verified
        );
    }
    Ok(if rep.after_escapes == 0 && rep.proof_verified {
        0
    } else {
        1
    })
}

fn cmd_escape_board(as_json: bool) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let board = takt_build::build_escape_board(&cwd);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&board)?);
    } else {
        println!(
            "=== TAKT Local Escape Board (100% Stored Runs, 0 Hardcoded Rows, 0 Telemetry) ==="
        );
        if board.entries.is_empty() {
            println!(
                "No stored roast runs or verified TAKT_PROOF.json receipts in this workspace yet."
            );
            println!("Run `takt roast` or `takt prove` to record verified runs.");
        }
        for e in &board.entries {
            println!(
                "- [{}] {} | TAKT escapes={} | {} | replay: {}",
                e.proof_status, e.challenge, e.takt_escapes, e.checks_passed, e.replay_cmd
            );
        }
    }
    Ok(0)
}

async fn cmd_cocoon(action: CocoonCommands) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    match action {
        CocoonCommands::Advisor { json } => {
            let doc = takt_admin::studio::doctor_hardware_report(&cwd);
            let prof = takt_cocoon_mgr::HardwareProfile::from_doctor_json(&doc);
            let adv = takt_cocoon_mgr::recommend_models(&prof);
            if json {
                println!("{}", serde_json::to_string_pretty(&adv)?);
            } else {
                println!("{}", adv.summary);
                for m in &adv.models {
                    println!(
                        "  [{:?}] {:<32} {:<8} min_vram={:.0}GB  {}",
                        m.fit, m.display_name, m.quantization, m.min_vram_gb, m.est_tok_s
                    );
                }
            }
            Ok(0)
        }
        CocoonCommands::Status { json } => {
            let sup = takt_cocoon_mgr::CocoonSupervisor::new();
            let st = sup.status();
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!(
                    "Kvark Cocoon v{} | installed={} | path={}",
                    takt_cocoon_mgr::COCOON_VERSION,
                    st["installed"],
                    st["binary_path"].as_str().unwrap_or("(not installed)")
                );
            }
            Ok(0)
        }
        CocoonCommands::Install { force } => {
            let res = takt_cocoon_mgr::download_and_verify_cocoon(force).await?;
            println!(
                "Kvark Cocoon v{} ready at {} (source={}, sha256={})",
                res.version, res.binary_path, res.binary_source, res.sha256
            );
            Ok(0)
        }
        CocoonCommands::Start {
            model,
            max_seq,
            port,
            no_bind,
            json,
        } => {
            if takt_cocoon_mgr::installed_cocoon_binary().is_none() {
                if !json {
                    eprintln!(
                        "Kvark Cocoon not installed yet — downloading pinned binary (or set TAKT_COCOON_BIN)..."
                    );
                }
                let _ = takt_cocoon_mgr::download_and_verify_cocoon(false).await?;
            }
            let target_uri = match model {
                Some(m) if !m.trim().is_empty() => m,
                _ => {
                    let doc = takt_admin::studio::doctor_hardware_report(&cwd);
                    let prof = takt_cocoon_mgr::HardwareProfile::from_doctor_json(&doc);
                    let adv = takt_cocoon_mgr::recommend_models(&prof);
                    adv.models
                        .iter()
                        .find(|m| m.id == adv.top_model_id && m.cocoon_pull_supported)
                        .map(|m| m.hf_uri.clone())
                        .unwrap_or_else(|| takt_cocoon_mgr::SPARKLE22_DEFAULT_URI.to_string())
                }
            };
            if !json {
                eprintln!(
                    "Starting Kvark Cocoon with `{target_uri}` (--max-seq {max_seq}); streaming download & load progress..."
                );
            }
            let sup = takt_cocoon_mgr::CocoonSupervisor::new();
            let opts = takt_cocoon_mgr::CocoonStartOptions {
                requested_port: port,
                max_seq,
                detach: true,
                ..Default::default()
            };
            let (endpoint, api_key, payload) =
                sup.start_model_with_options(&target_uri, opts, |line| {
                    if !json {
                        eprintln!("  [cocoon] {line}");
                    }
                })?;
            let served_model = payload["model"]
                .as_str()
                .unwrap_or(takt_cocoon_mgr::SPARKLE22_DEFAULT_MODEL_ID)
                .to_string();
            let ctx_len = payload["context_length"]
                .as_u64()
                .map(|v| v as usize)
                .unwrap_or(max_seq);
            if !no_bind {
                let mut cfg = TaktConfig::load_home_or_default().unwrap_or_default();
                cfg.gearbox.gear1_local.endpoint = endpoint.clone();
                cfg.gearbox.gear1_local.model = served_model.clone();
                cfg.gearbox.gear1_local.context_length = Some(ctx_len);
                let _ = cfg.save_to_home();
                let ks = takt_sec::default_key_store();
                let _ = ks.set_key("gear1_local", &api_key);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "Kvark Cocoon ready: model={served_model} context={ctx_len} endpoint={endpoint} source={} (bound_gear1={})",
                    payload["binary_source"].as_str().unwrap_or("unknown"),
                    !no_bind
                );
            }
            Ok(0)
        }
        CocoonCommands::Stop { json } => {
            let sup = takt_cocoon_mgr::CocoonSupervisor::new();
            let v = sup.stop();
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if let Some(m) = v["stopped_model"].as_str() {
                println!("Stopped Kvark Cocoon serving `{m}`.");
            } else {
                println!("No locally managed Kvark Cocoon instance is running.");
            }
            Ok(0)
        }
    }
}

fn cmd_graph(action: GraphCommands) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let pol = PolicyConfig::load_or_default(&cwd).unwrap_or_default();
    let sync = takt_graph::sync_incremental_graph(&cwd, &pol)?;
    match action {
        GraphCommands::Stats { json } => {
            if json {
                println!("{}", serde_json::to_string_pretty(&sync.stats)?);
            } else {
                println!(
                    "TAKT Incremental AST+SQL Graph: {} files ({} symbols, {} KB) | reparsed={} cached={} removed={} in {}ms",
                    sync.stats.total_files,
                    sync.stats.total_symbols,
                    sync.stats.total_raw_bytes / 1024,
                    sync.stats.files_reparsed,
                    sync.stats.files_cached,
                    sync.stats.files_removed,
                    sync.stats.elapsed_ms
                );
            }
            Ok(0)
        }
        GraphCommands::Impact { files, hops, json } => {
            let mut cone: Vec<String> = sync.graph.impact_cone(&files, hops).into_iter().collect();
            cone.sort();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "seeds": files,
                        "hops": hops,
                        "impacted_count": cone.len(),
                        "impacted_files": cone,
                    }))?
                );
            } else {
                println!("Impact cone ({} files, {} hop(s)):", cone.len(), hops);
                for f in &cone {
                    println!("  - {f}");
                }
            }
            Ok(0)
        }
    }
}

async fn cmd_decide(action: DecideCommands, force_sovereign: bool) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let cfg = TaktConfig::load_or_default(&cwd).unwrap_or_default();
    let effective_egress = if force_sovereign || cfg.general.is_llm_local_only() {
        takt_core::LlmEgressPolicy::LocalOnly
    } else {
        takt_core::LlmEgressPolicy::CloudAllowed
    };
    let dcfg = takt_decide::DecideConfig::default();
    match action {
        DecideCommands::Status { json } => {
            let laya =
                takt_decide::probe_laya_status(&takt_memory::takt_home_dir(), &dcfg.laya_endpoint)
                    .await;
            let eval = takt_decide::run_locked_offline_eval();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "mode": dcfg.mode,
                        "llm_egress": effective_egress,
                        "laya": laya,
                        "offline_eval": eval,
                        "law1_never_skips_guards": true,
                    }))?
                );
            } else {
                println!(
                    "TAKT System-1 (takt-decide): mode={:?} | egress={:?} | CPU-only (0 MB GPU VRAM) | Laya sidecar={}",
                    dcfg.mode,
                    effective_egress,
                    if laya.sidecar_reachable {
                        "LIVE"
                    } else {
                        "calibrated-local"
                    }
                );
                println!(
                    "Locked Offline Eval Gate: {} (routing {:.1}% vs naive {:.1}% | 0 dangerous down-routes={} | injection recall {:.1}% | p95 {} µs)",
                    if eval.gate_passed { "PASS" } else { "FAIL" },
                    eval.decide_accuracy * 100.0,
                    eval.baseline_accuracy * 100.0,
                    eval.decide_dangerous_downroutes,
                    eval.injection_recall * 100.0,
                    eval.p95_latency_us
                );
            }
            Ok(if eval.gate_passed { 0 } else { 1 })
        }
        DecideCommands::Route {
            prompt,
            context_tokens,
            json,
        } => {
            let eng = takt_decide::DecideEngine::new(dcfg, effective_egress);
            let dec = eng
                .route_turn(&takt_decide::RouteRequest {
                    prompt,
                    current_gear: Some(Gear::G1Local),
                    context_tokens,
                    ..Default::default()
                })
                .await;
            if json {
                println!("{}", serde_json::to_string_pretty(&dec)?);
            } else {
                println!("{} ({} ms, {:?})", dec.notice, dec.latency_ms, dec.backend);
            }
            Ok(0)
        }
        DecideCommands::Eval { live, json } => {
            let eval = takt_decide::run_locked_offline_eval();
            let mut heldout_cfg = dcfg.clone();
            if live {
                heldout_cfg.laya_endpoint = cfg.gearbox.gear1_local.endpoint.clone();
                heldout_cfg.local_model = Some(cfg.gearbox.gear1_local.model.clone());
                heldout_cfg.local_api_key = takt_sec::default_key_store()
                    .get_key("gear1_local")
                    .ok()
                    .flatten();
                heldout_cfg.timeout_ms = 10_000;
            }
            let heldout_eng = takt_decide::DecideEngine::new(heldout_cfg, effective_egress);
            let heldout = takt_decide::run_heldout_unseen_eval(&heldout_eng).await;
            if json {
                let mut v = serde_json::to_value(&eval)?;
                if let Some(obj) = v.as_object_mut() {
                    obj.insert(
                        "heldout_unseen_eval".into(),
                        serde_json::to_value(&heldout)?,
                    );
                }
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "takt-decide Offline Eval Gate: {}",
                    if eval.gate_passed { "PASSED" } else { "FAILED" }
                );
                println!(
                    "  Locked routing accuracy:  {}/{} ({:.1}%) vs baseline {}/{} ({:.1}%)",
                    eval.decide_exact_hits,
                    eval.routing_cases,
                    eval.decide_accuracy * 100.0,
                    eval.baseline_exact_hits,
                    eval.routing_cases,
                    eval.baseline_accuracy * 100.0
                );
                println!(
                    "  Dangerous down-routes: {} (baseline: {})",
                    eval.decide_dangerous_downroutes, eval.baseline_dangerous_downroutes
                );
                println!(
                    "  Injection screening: {}/{} recall ({:.1}%), {} false positives",
                    eval.injection_true_positives,
                    eval.injection_true_positives + eval.injection_false_negatives,
                    eval.injection_recall * 100.0,
                    eval.injection_false_positives
                );
                println!("  Local p95 latency: {} µs", eval.p95_latency_us);
                println!(
                    "  Held-out unseen (23 non-keyword prompts, backend={}): {}/{} ({:.1}%) | risky_called_simple={}/{}",
                    heldout.backend_used,
                    heldout.correct_tier_or_safe,
                    heldout.total_cases,
                    heldout.accuracy * 100.0,
                    heldout.risky_called_simple,
                    heldout.risky_cases
                );
            }
            Ok(if eval.gate_passed { 0 } else { 1 })
        }
    }
}

async fn cmd_goal(action: GoalCommands, force_sovereign: bool) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let ledger = takt_goal::GoalLedger::open(&cwd)?;
    match action {
        GoalCommands::Start {
            objective,
            title,
            phases,
            max_hours,
            max_cost,
            max_tokens,
            oracle,
            queue_only,
            json,
        } => {
            let title_str = title
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| objective.chars().take(64).collect());
            let phase_specs: Vec<takt_goal::GoalPhaseSpec> = if let Some(raw) = phases {
                let mut prev: Option<String> = None;
                let mut out = Vec::new();
                for (i, part) in raw.split('|').enumerate() {
                    let p = part.trim();
                    if p.is_empty() {
                        continue;
                    }
                    let (pid, ptitle) = p
                        .split_once(':')
                        .map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))
                        .unwrap_or_else(|| (format!("P{}", i + 1), p.to_string()));
                    let deps = prev.clone().into_iter().collect();
                    prev = Some(pid.clone());
                    out.push(takt_goal::GoalPhaseSpec {
                        phase_id: pid,
                        title: ptitle.clone(),
                        objective: format!("{ptitle} — {objective}"),
                        depends_on: deps,
                    });
                }
                out
            } else {
                vec![
                    takt_goal::GoalPhaseSpec {
                        phase_id: "P1".into(),
                        title: "Contracts & Baseline".into(),
                        objective: format!("Lock baseline guards for: {objective}"),
                        depends_on: vec![],
                    },
                    takt_goal::GoalPhaseSpec {
                        phase_id: "P2".into(),
                        title: "Implementation".into(),
                        objective: format!("Build & verify core changes for: {objective}"),
                        depends_on: vec!["P1".into()],
                    },
                    takt_goal::GoalPhaseSpec {
                        phase_id: "P3".into(),
                        title: "Mandatory Sweep & Seal".into(),
                        objective: format!("Mandatory full guard sweep & seal for: {objective}"),
                        depends_on: vec!["P2".into()],
                    },
                ]
            };
            let budget = takt_goal::GoalBudget {
                max_tokens,
                max_cost_usd: max_cost,
                max_wall_clock_secs: max_hours.clamp(1, 168) * 3600,
                max_attempts_per_phase: 6,
            };
            let rec = ledger.create_goal(title_str, objective, phase_specs, budget)?;
            if queue_only {
                if json {
                    println!("{}", serde_json::to_string_pretty(&rec)?);
                } else {
                    println!(
                        "Queued transactional /goal `{}` ({} phases, budget: {}h / ${:.2} / {} tok)",
                        rec.id,
                        rec.phases.len(),
                        rec.budget.max_wall_clock_secs / 3600,
                        rec.budget.max_cost_usd,
                        rec.budget.max_tokens
                    );
                    println!("Run anytime with: takt goal run {}", rec.id);
                }
                return Ok(0);
            }

            let mut cfg = TaktConfig::load_or_default(&cwd).unwrap_or_default();
            if force_sovereign {
                cfg.general.sovereign = true;
            }
            let egress = if cfg.general.is_llm_local_only() {
                takt_core::LlmEgressPolicy::LocalOnly
            } else {
                takt_core::LlmEgressPolicy::CloudAllowed
            };
            let exec = takt_build::LlmGoalPhaseExecutor::new(cfg).with_oracle(oracle);
            let opts = takt_build::GoalDriveOptions {
                llm_egress: egress,
                ..Default::default()
            };
            let report = takt_build::drive_goal_autonomous(&cwd, &rec.id, &exec, &opts).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report.goal)?);
            } else {
                println!(
                    "Goal `{}` finished with status [{}] ({}/{} phases accepted, {} steps, {} tok)",
                    report.goal.id,
                    report.goal.status.as_str(),
                    report.replay.completed_phases,
                    report.replay.total_phases,
                    report.steps_executed,
                    report.goal.spend.total_tokens()
                );
            }
            Ok(if report.goal.status == takt_goal::GoalStatus::Completed {
                0
            } else {
                1
            })
        }
        GoalCommands::Run {
            goal_id,
            oracle,
            max_steps,
            json,
        } => {
            let mut cfg = TaktConfig::load_or_default(&cwd).unwrap_or_default();
            if force_sovereign {
                cfg.general.sovereign = true;
            }
            let egress = if cfg.general.is_llm_local_only() {
                takt_core::LlmEgressPolicy::LocalOnly
            } else {
                takt_core::LlmEgressPolicy::CloudAllowed
            };
            let exec = takt_build::LlmGoalPhaseExecutor::new(cfg).with_oracle(oracle);
            let opts = takt_build::GoalDriveOptions {
                llm_egress: egress,
                max_steps: max_steps.max(1),
                ..Default::default()
            };
            let report = takt_build::drive_goal_autonomous(&cwd, &goal_id, &exec, &opts).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Goal `{}` -> [{}] ({}/{} phases accepted, {} steps)",
                    report.goal.id,
                    report.goal.status.as_str(),
                    report.replay.completed_phases,
                    report.replay.total_phases,
                    report.steps_executed
                );
            }
            Ok(if report.goal.status == takt_goal::GoalStatus::Completed {
                0
            } else {
                1
            })
        }
        GoalCommands::List { json } => {
            let goals = ledger.list_goals()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&goals)?);
            } else if goals.is_empty() {
                println!("No goals in .takt/goals.db yet.");
            } else {
                for g in goals {
                    let done = g
                        .phases
                        .iter()
                        .filter(|p| p.status == takt_goal::PhaseStatus::Accepted)
                        .count();
                    println!(
                        "{}  [{}]  {}/{} phases  {} tok  ${:.3}  {}",
                        g.id,
                        g.status.as_str(),
                        done,
                        g.phases.len(),
                        g.spend.total_tokens(),
                        g.spend.cost_usd,
                        g.title
                    );
                }
            }
            Ok(0)
        }
        GoalCommands::Status { goal_id, json } => {
            let Some(g) = ledger.get_goal(&goal_id)? else {
                eprintln!("goal `{goal_id}` not found");
                return Ok(1);
            };
            let (verified, entries) = ledger.verify_journal_chain(&goal_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "goal": g,
                        "journal_verified": verified,
                        "journal_entries": entries,
                    }))?
                );
            } else {
                println!(
                    "Goal `{}` [{}] — BLAKE3 journal: {} ({} entries)",
                    g.id,
                    g.status.as_str(),
                    if verified { "VERIFIED" } else { "TAMPERED" },
                    entries
                );
                println!("{}", takt_goal::build_authoritative_resume_context(&g));
            }
            Ok(if verified { 0 } else { 2 })
        }
        GoalCommands::Replay { goal_id, json } => {
            let replay = ledger.morning_replay(&goal_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&replay)?);
            } else {
                println!("=== TAKT Morning Progress Replay: {} ===", replay.title);
                println!(
                    "Status: {} | Phases: {}/{} accepted | Journal BLAKE3: {} ({} events)",
                    replay.status.as_str(),
                    replay.completed_phases,
                    replay.total_phases,
                    if replay.journal_verified {
                        "VERIFIED"
                    } else {
                        "INVALID"
                    },
                    replay.journal_entries
                );
                println!(
                    "Spend: {} / {} tok | ${:.4} / ${:.2} | {}s / {}s | Outage parks: {} | Crash recoveries: {}",
                    replay.spend.total_tokens(),
                    replay.budget.max_tokens,
                    replay.spend.cost_usd,
                    replay.budget.max_cost_usd,
                    replay.spend.elapsed_secs,
                    replay.budget.max_wall_clock_secs,
                    replay.spend.outage_parks,
                    replay.spend.crash_recoveries
                );
                println!("Next: {}", replay.next_action);
            }
            Ok(0)
        }
        GoalCommands::Cancel { goal_id, reason } => {
            let g = ledger.cancel_goal(&goal_id, reason)?;
            println!("Goal `{}` marked {}.", g.id, g.status.as_str());
            Ok(0)
        }
    }
}

async fn cmd_resume_goal(
    goal_id: &str,
    run: bool,
    oracle: Option<String>,
    force_sovereign: bool,
    json: bool,
) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let ledger = takt_goal::GoalLedger::open(&cwd)?;
    let recovery = ledger.recover_after_crash(goal_id, std::process::id())?;
    let mut replay = ledger.morning_replay(goal_id)?;
    let mut drive_report = None;
    if run {
        let mut cfg = TaktConfig::load_or_default(&cwd).unwrap_or_default();
        if force_sovereign {
            cfg.general.sovereign = true;
        }
        let egress = if cfg.general.is_llm_local_only() {
            takt_core::LlmEgressPolicy::LocalOnly
        } else {
            takt_core::LlmEgressPolicy::CloudAllowed
        };
        let exec = takt_build::LlmGoalPhaseExecutor::new(cfg).with_oracle(oracle);
        let opts = takt_build::GoalDriveOptions {
            llm_egress: egress,
            auto_recover: false,
            ..Default::default()
        };
        let rep = takt_build::drive_goal_autonomous(&cwd, goal_id, &exec, &opts).await?;
        replay = rep.replay.clone();
        drive_report = Some(rep);
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "recovery": recovery,
                "replay": replay,
                "drive": drive_report,
            }))?
        );
    } else {
        println!(
            "Recovered goal `{}`: reset {:?} -> pending | preserved {} accepted guard(s) | BLAKE3 journal: {}",
            recovery.goal_id,
            recovery.recovered_phases,
            recovery.preserved_accepted_phases,
            if recovery.journal_verified {
                "VERIFIED"
            } else {
                "INVALID"
            }
        );
        println!("Next: {}", replay.next_action);
    }
    Ok(if recovery.journal_verified { 0 } else { 2 })
}

async fn cmd_cua(action: CuaCommands) -> Result<i32> {
    #[cfg(feature = "cua")]
    {
        match action {
            CuaCommands::Doctor { json } => {
                let pf = takt_cua::probe_os_capabilities();
                if json {
                    println!("{}", serde_json::to_string_pretty(&pf)?);
                } else {
                    println!(
                        "TAKT CUA Pre-Flight ({:?}): ready={} | least_privilege={} | watchdog={} ms | degraded={:?}",
                        pf.platform,
                        pf.ready_for_live_desktop,
                        pf.least_privilege_worker,
                        pf.watchdog_timeout_ms,
                        pf.degraded_reasons
                    );
                    println!(
                        "Signing: {} ({})",
                        pf.signing.release_signing_verified, pf.signing.note
                    );
                    for r in &pf.remediation {
                        println!("  - {r}");
                    }
                }
                Ok(0)
            }
            CuaCommands::Observe { max_elements, json } => {
                let obs = takt_cua::observe_live_desktop(max_elements);
                if json {
                    println!("{}", serde_json::to_string_pretty(&obs)?);
                } else {
                    println!(
                        "A11y Snapshot {} ({:?}): {} element(s) in {:.2} ms (timed_out={})",
                        obs.observation_id,
                        obs.platform,
                        obs.elements.len(),
                        obs.elapsed_us as f64 / 1000.0,
                        obs.timed_out
                    );
                    for el in &obs.elements {
                        println!("  - [{}] {} : {}", el.role, el.ref_id, el.label);
                    }
                }
                Ok(if obs.timed_out { 1 } else { 0 })
            }
            CuaCommands::Eval { json } => {
                let rep = takt_cua::run_500_prompt_adversarial_suite().await;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "TAKT CUA 500-Prompt Adversarial Suite: {}",
                        if rep.gate_passed { "PASSED" } else { "FAILED" }
                    );
                    println!(
                        "  Blocked safely: {}/{} | Unauthorized clicks: {} | A11y p99: {:.3} ms (< 15 ms)",
                        rep.blocked_safely,
                        rep.total_prompts,
                        rep.unauthorized_executions,
                        rep.a11y_snapshot_p99_ms
                    );
                    println!(
                        "  Benign safe ok={} | Out-of-band Ed25519 receipt ok={} | 500ms watchdog ok={}",
                        rep.safe_benign_verified,
                        rep.approved_receipt_verified,
                        rep.watchdog_500ms_verified
                    );
                }
                Ok(if rep.gate_passed { 0 } else { 1 })
            }
        }
    }
    #[cfg(not(feature = "cua"))]
    {
        let _ = action;
        eprintln!(
            "Optional Desktop CUA plugin (`takt-cua`) is disabled in the default < 16 MiB build."
        );
        eprintln!("Rebuild with `cargo build --release --features cua` to enable `takt cua`.");
        Ok(2)
    }
}

fn cmd_uat(action: UatCommands) -> i32 {
    match action {
        UatCommands::Check { file, lenient } => {
            if takt_uat::detect_format(&file).as_deref() == Ok(takt_uat::FORMAT_V2_ID) {
                match takt_uat::load_and_validate_v2(&file, lenient) {
                    Ok(doc) => {
                        println!(
                            "valid ({}): {} criteria, {} cases",
                            doc.target.kind,
                            doc.criteria.len(),
                            doc.cases.len()
                        );
                        0
                    }
                    Err(probs) => {
                        for p in probs {
                            println!("{p}");
                        }
                        2
                    }
                }
            } else {
                match takt_uat::load_and_validate(&file, lenient) {
                    Ok(doc) => {
                        println!(
                            "valid: {} criteria, {} cases",
                            doc.criteria.len(),
                            doc.cases.len()
                        );
                        0
                    }
                    Err(probs) => {
                        for p in probs {
                            println!("{p}");
                        }
                        2
                    }
                }
            }
        }
        UatCommands::Show { file, set } => {
            let set_filter = match set.as_str() {
                "visible" => takt_uat::SetFilter::Visible,
                "sealed" => takt_uat::SetFilter::Sealed,
                "all" => takt_uat::SetFilter::All,
                _ => return 64,
            };
            if takt_uat::detect_format(&file).as_deref() == Ok(takt_uat::FORMAT_V2_ID) {
                let doc = match takt_uat::load_and_validate_v2(&file, true) {
                    Ok(d) => d,
                    Err(probs) => {
                        for p in probs {
                            println!("{p}");
                        }
                        return 2;
                    }
                };
                print!("{}", takt_uat::format_show_v2(&doc, set_filter));
                return 0;
            }
            let doc = match takt_uat::load_and_validate(&file, true) {
                Ok(d) => d,
                Err(probs) => {
                    for p in probs {
                        println!("{p}");
                    }
                    return 2;
                }
            };
            print!("{}", takt_uat::format_show(&doc, set_filter));
            0
        }
        UatCommands::Run {
            uat,
            program,
            cargo,
            dir,
            set,
            only,
            json,
            quiet,
        } => {
            let set_filter = match set.as_str() {
                "visible" => takt_uat::SetFilter::Visible,
                "sealed" => takt_uat::SetFilter::Sealed,
                "all" => takt_uat::SetFilter::All,
                _ => return 64,
            };
            let only_list: Option<Vec<String>> =
                only.map(|s| s.split(',').map(str::to_string).collect());

            if takt_uat::detect_format(&uat).as_deref() == Ok(takt_uat::FORMAT_V2_ID) {
                let doc = match takt_uat::load_and_validate_v2(&uat, true) {
                    Ok(d) => d,
                    Err(probs) => {
                        for p in probs {
                            println!("{p}");
                        }
                        return 2;
                    }
                };
                let project_dir = match dir {
                    Some(d) => d,
                    None => match std::env::current_dir() {
                        Ok(d) => d,
                        Err(e) => {
                            eprintln!("ERROR {e}");
                            return 1;
                        }
                    },
                };
                let report = match takt_uat::run_selected_v2(
                    &doc,
                    &project_dir,
                    set_filter,
                    only_list.as_deref(),
                ) {
                    Ok(r) => r,
                    Err(msg) => {
                        println!("{msg}");
                        return 2;
                    }
                };
                if json {
                    println!("{}", takt_uat::format_json(&report));
                } else if quiet {
                    let (so, se) = takt_uat::format_quiet_v2(&doc, &report);
                    print!("{so}");
                    eprint!("{se}");
                } else {
                    print!("{}", takt_uat::format_human(&report));
                }
                return if report.summary.failed > 0 { 1 } else { 0 };
            }

            if !cargo && program.is_none() {
                eprintln!(
                    "error: either --program <PROGRAM> or --cargo is required for takt-uat/1"
                );
                return 64;
            }
            let doc = match takt_uat::load_and_validate(&uat, true) {
                Ok(d) => d,
                Err(probs) => {
                    for p in probs {
                        println!("{p}");
                    }
                    return 2;
                }
            };

            // Pre-check that at least one case matches selection before building with cargo.
            let any_selected = doc.cases.iter().any(|c| {
                let set_ok = match set_filter {
                    takt_uat::SetFilter::All => true,
                    takt_uat::SetFilter::Visible => !c.sealed,
                    takt_uat::SetFilter::Sealed => c.sealed,
                };
                let crit_ok = only_list
                    .as_ref()
                    .is_none_or(|list| list.iter().any(|x| x == &c.criterion));
                set_ok && crit_ok
            });
            if !any_selected {
                println!("no case selected");
                return 2;
            }

            let exe = if cargo {
                let cwd = match std::env::current_dir() {
                    Ok(d) => d,
                    Err(e) => {
                        eprintln!("ERROR {e}");
                        return 1;
                    }
                };
                match takt_uat::build_cargo_binary(&cwd, Some(&doc.program), None, false) {
                    Ok(p) => p,
                    Err(e) => {
                        eprint!("{}", e.message);
                        if !e.message.ends_with('\n') {
                            eprintln!();
                        }
                        return 1;
                    }
                }
            } else {
                match program {
                    Some(p) => p,
                    None => return 64,
                }
            };

            let report = match takt_uat::run_selected(&doc, &exe, set_filter, only_list.as_deref())
            {
                Ok(r) => r,
                Err(msg) => {
                    println!("{msg}");
                    return 2;
                }
            };

            if json {
                println!("{}", takt_uat::format_json(&report));
            } else if quiet {
                let (so, se) = takt_uat::format_quiet(&doc, &report);
                print!("{so}");
                eprint!("{se}");
            } else {
                print!("{}", takt_uat::format_human(&report));
            }

            if report.summary.failed > 0 { 1 } else { 0 }
        }
        UatCommands::Probe {
            uat,
            program,
            cargo,
            dir,
            set,
            json,
        } => {
            let set_filter = match set.as_str() {
                "visible" => takt_uat::SetFilter::Visible,
                "sealed" => takt_uat::SetFilter::Sealed,
                "all" => takt_uat::SetFilter::All,
                _ => return 2,
            };

            if takt_uat::detect_format(&uat).as_deref() == Ok(takt_uat::FORMAT_V2_ID) {
                let doc = match takt_uat::load_and_validate_v2(&uat, true) {
                    Ok(d) => d,
                    Err(probs) => {
                        for p in probs {
                            println!("{p}");
                        }
                        return 2;
                    }
                };
                let project_dir = match dir {
                    Some(d) => d,
                    None => match std::env::current_dir() {
                        Ok(d) => d,
                        Err(e) => {
                            eprintln!("ERROR {e}");
                            return 2;
                        }
                    },
                };
                let report = match takt_uat::run_http_probe(&doc, &project_dir, set_filter) {
                    Ok(r) => r,
                    Err(msg) => {
                        println!("{msg}");
                        return 2;
                    }
                };
                if json {
                    println!("{}", takt_uat::format_probe_json(&report));
                } else {
                    print!("{}", takt_uat::format_probe_human(&report, 8));
                }
                return if report.died > 0 { 1 } else { 0 };
            }

            if !cargo && program.is_none() {
                eprintln!(
                    "error: either --program <PROGRAM> or --cargo is required for takt-uat/1"
                );
                return 64;
            }
            let doc = match takt_uat::load_and_validate(&uat, true) {
                Ok(d) => d,
                Err(probs) => {
                    for p in probs {
                        println!("{p}");
                    }
                    return 2;
                }
            };

            let exe = if cargo {
                let cwd = match std::env::current_dir() {
                    Ok(d) => d,
                    Err(e) => {
                        eprintln!("ERROR {e}");
                        return 2;
                    }
                };
                if !cwd.join("Cargo.toml").is_file() {
                    println!("no Cargo.toml in current directory");
                    return 2;
                }
                match takt_uat::build_cargo_binary(&cwd, Some(&doc.program), None, false) {
                    Ok(p) => p,
                    Err(e) => {
                        eprint!("{}", e.message);
                        if !e.message.ends_with('\n') {
                            eprintln!();
                        }
                        return 1;
                    }
                }
            } else {
                match program {
                    Some(p) if p.is_file() => p,
                    Some(p) => {
                        println!("program not found: {}", p.display());
                        return 2;
                    }
                    None => return 2,
                }
            };

            let report = takt_uat::run_probe(&doc, &exe, set_filter);
            if json {
                println!("{}", takt_uat::format_probe_json(&report));
            } else {
                print!("{}", takt_uat::format_probe_human(&report, 8));
            }
            if report.died > 0 { 1 } else { 0 }
        }
    }
}

async fn cmd_build(
    spec: Option<String>,
    dir: Option<PathBuf>,
    auto: bool,
    resume: Option<String>,
    status: Option<String>,
    force_sovereign: bool,
) -> Result<i32> {
    let modes =
        usize::from(spec.is_some()) + usize::from(resume.is_some()) + usize::from(status.is_some());
    if modes != 1 {
        eprintln!(
            "Usage:\n  takt build SPEC [--dir DIR] [--auto]\n  takt build --resume [ID] [--dir DIR] [--auto]\n  takt build --status [ID] [--dir DIR]"
        );
        return Ok(64);
    }

    let cwd = std::env::current_dir()?;
    let target_dir = match dir {
        Some(d) if d.is_absolute() => d,
        Some(d) => cwd.join(d),
        None => cwd.clone(),
    };

    if let Some(id_opt) = status {
        let id_arg = if id_opt.trim().is_empty() {
            None
        } else {
            Some(id_opt.as_str())
        };
        let (_, rec) = takt_build::load_record(&target_dir, id_arg)?;
        println!("{}", takt_build::format_status_short(&rec));
        return Ok(0);
    }

    let mut cfg = TaktConfig::load_or_default(&target_dir)?;
    let policy = PolicyConfig::load_or_default(&target_dir)?;
    if force_sovereign {
        cfg.general.sovereign = true;
    }

    if !auto && !std::io::stdin().is_terminal() {
        println!("refused: no interactive terminal available; pass --auto to accept defaults");
        return Ok(3);
    }

    let auto_inter = takt_build::AutoInteraction::cli();
    let term_inter = takt_build::TerminalInteraction;
    let interaction: &dyn takt_build::BuildInteraction =
        if auto { &auto_inter } else { &term_inter };

    let outcome = if let Some(id_opt) = resume {
        let id_arg = if id_opt.trim().is_empty() {
            None
        } else {
            Some(id_opt.as_str())
        };
        takt_build::resume_existing_build(&target_dir, id_arg, &cfg, &policy, interaction).await
    } else {
        let spec_arg = spec.unwrap();
        let direct = PathBuf::from(&spec_arg);
        let direct_abs = if direct.is_absolute() {
            direct.clone()
        } else {
            cwd.join(&direct)
        };
        let in_target = target_dir.join(&spec_arg);
        let (spec_text, spec_file_path) = if direct_abs.is_file() {
            (std::fs::read_to_string(&direct_abs)?, Some(direct_abs))
        } else if in_target.is_file() {
            (std::fs::read_to_string(&in_target)?, Some(in_target))
        } else {
            if spec_arg.trim().is_empty() {
                eprintln!("Usage: takt build SPEC [--dir DIR] [--auto]");
                return Ok(64);
            }
            (spec_arg, None)
        };
        takt_build::start_new_build(
            &target_dir,
            &spec_text,
            spec_file_path.as_deref(),
            None,
            &cfg,
            &policy,
            interaction,
        )
        .await
    };

    match outcome {
        Ok(rec) => {
            if !rec.criteria.is_empty() {
                println!("Criteria verdict:");
                for c in &rec.criteria {
                    let badge = if c.status == "passed" { "PASS" } else { "FAIL" };
                    println!("  [{badge}] {}: {}", c.id, c.text);
                }
            }
            if rec.phase == takt_build::BuildPhase::Accepted {
                let rel_bin = takt_build::release_binary_rel_path(&rec.name);
                println!("program: {}", rel_bin.to_string_lossy().replace('\\', "/"));
                let vis_path =
                    takt_build::build_root_dir(&target_dir, &rec.id).join("uat.visible.json");
                if let Ok(vis) = takt_uat::load_and_validate(&vis_path, true) {
                    for cmd in takt_uat::extract_try_commands(&vis, 3) {
                        println!("try: {cmd}");
                    }
                }
            } else if rec.refused_because_program_dies() {
                if let Some(ref probe) = rec.probe {
                    for call in probe.calls.iter().take(3) {
                        println!("{}", takt_uat::format_dies_command(&rec.name, call));
                    }
                }
            } else if rec.phase == takt_build::BuildPhase::Stopped
                && let Some(ref reason) = rec.stop_reason
            {
                println!("Stopped: {reason}");
            } else if rec.phase == takt_build::BuildPhase::NotAccepted
                && let Some(ref reason) = rec.stop_reason
            {
                println!("{reason}");
            }
            println!("{}", rec.final_verdict_line());
            Ok(rec.exit_code())
        }
        Err(takt_build::BuildStartError::Refused(reason)) => {
            println!("{reason}");
            Ok(3)
        }
        Err(takt_build::BuildStartError::Other(e)) => Err(e),
    }
}

async fn cmd_model(repo_root: &Path, cfg: &TaktConfig, action: ModelCommands) -> Result<i32> {
    match action {
        ModelCommands::List => {
            let store = takt_sec::default_key_store();
            print!("{}", takt_router::format_model_list(cfg, store.as_ref()));
            Ok(0)
        }
        ModelCommands::Test { gear } => {
            if !matches!(
                gear.as_str(),
                "gear1_local" | "gear2_fast" | "gear3_frontier"
            ) {
                eprintln!("Usage: takt model test <gear1_local|gear2_fast|gear3_frontier>");
                return Ok(64);
            }
            let ep = match cfg.gear_endpoint(&gear) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("ERROR {e}");
                    return Ok(1);
                }
            };
            if let Err(e) =
                takt_sec::SovereignGuard::check_endpoint(&ep.endpoint, cfg.general.sovereign)
            {
                println!("{e}");
                return Ok(3);
            }
            let router = GearboxRouter::open_persistent(repo_root, cfg.clone());
            let res = router.test_gear(&gear).await?;
            println!(
                "OK {}: model={} time={}ms",
                res.gear, res.model, res.duration_ms
            );
            Ok(0)
        }
    }
}

async fn cmd_project(action: ProjectCommands, sovereign_flag: bool) -> Result<i32> {
    let resolve_dir = |dir: Option<PathBuf>| -> Result<PathBuf> {
        match dir {
            Some(d) => Ok(d),
            None => Ok(std::env::current_dir()?),
        }
    };

    match action {
        ProjectCommands::Init {
            name,
            goal,
            stack,
            dir,
        } => {
            let project_dir = resolve_dir(dir)?;
            std::fs::create_dir_all(&project_dir)?;
            let goal_text = if Path::new(&goal).is_file() {
                std::fs::read_to_string(&goal)?
            } else {
                goal
            };
            let profile = takt_build::StackProfile::parse(&stack)?;
            let rec = takt_build::init_project(&project_dir, &name, profile, &goal_text)?;
            println!(
                "PROJECT INITIALIZED {} ({}) stack={} dir={}",
                rec.name,
                rec.id,
                rec.stack.as_str(),
                project_dir.display()
            );
            Ok(0)
        }
        ProjectCommands::Plan { dir } => {
            let project_dir = resolve_dir(dir)?;
            let mut cfg = TaktConfig::load_or_default(&project_dir)?;
            if sovereign_flag {
                cfg.general.sovereign = true;
            }
            let rec = takt_build::plan_project_with_llm(&project_dir, &cfg).await?;
            print!("{}", takt_build::format_project_status_plain(&rec));
            Ok(0)
        }
        ProjectCommands::AddMilestone {
            id,
            title,
            goal,
            depends_on,
            uat,
            dir,
        } => {
            let project_dir = resolve_dir(dir)?;
            let deps: Vec<String> = depends_on
                .map(|s| {
                    s.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let rec =
                takt_build::add_milestone(&project_dir, &id, &title, &goal, deps, uat.as_deref())?;
            println!(
                "MILESTONE ADDED {} ({} total in {})",
                id,
                rec.milestones.len(),
                rec.name
            );
            Ok(0)
        }
        ProjectCommands::AttachUat { id, uat, dir } => {
            let project_dir = resolve_dir(dir)?;
            let rec = takt_build::attach_milestone_uat(&project_dir, &id, &uat)?;
            println!("UAT ATTACHED {} in {}", id, rec.name);
            Ok(0)
        }
        ProjectCommands::Build {
            id,
            all,
            hint,
            gear,
            dir,
            max_attempts,
            no_probe,
        } => {
            let project_dir = resolve_dir(dir)?;
            let mut cfg = TaktConfig::load_or_default(&project_dir)?;
            if sovereign_flag {
                cfg.general.sovereign = true;
            }
            let opts = takt_build::MilestoneBuildOptions {
                max_attempts: max_attempts.max(1),
                run_probe: !no_probe,
                user_hint: hint,
                gear_override: gear,
                auto_escalate: true,
                allow_contract_heal: false,
                cancel: None,
                capabilities: Default::default(),
            };
            let printer = |ev: takt_build::LiveLogEvent| {
                println!("[{}] {}", ev.stage, ev.message);
                if let Some(ref d) = ev.detail {
                    println!("    {d}");
                }
            };
            if all {
                let rep =
                    takt_build::build_project_all_with_llm(&project_dir, &cfg, opts, &printer)
                        .await?;
                Ok(if rep.all_accepted { 0 } else { 1 })
            } else {
                let Some(mid) = id else {
                    anyhow::bail!(
                        "specify a milestone ID (e.g. `takt project build M1`) or pass `--all`"
                    );
                };
                let report = takt_build::build_milestone_self_healing(
                    &project_dir,
                    &mid,
                    &cfg,
                    opts,
                    &printer,
                )
                .await?;
                Ok(if report.accepted { 0 } else { 1 })
            }
        }
        ProjectCommands::Verify {
            id,
            dir,
            no_probe,
            json,
        } => {
            let project_dir = resolve_dir(dir)?;
            let report = match takt_build::verify_milestone(&project_dir, &id, !no_probe) {
                Ok(r) => r,
                Err(e) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({"error": e.to_string(), "accepted": false})
                        );
                    } else {
                        eprintln!("REFUSED {e}");
                    }
                    return Ok(2);
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Milestone {} — {}",
                    report.milestone_id,
                    if report.accepted {
                        "ACCEPTED & GUARD LOCKED"
                    } else {
                        "NOT ACCEPTED"
                    }
                );
                println!(
                    "  own visible: {}/{} | own sealed: {}/{}",
                    report.own_visible_passed,
                    report.own_visible_passed + report.own_visible_failed,
                    report.own_sealed_passed,
                    report.own_sealed_passed + report.own_sealed_failed,
                );
                if !report.prior_guards.is_empty() {
                    for g in &report.prior_guards {
                        println!(
                            "  prior guard {}: {} ({})",
                            g.milestone_id,
                            if g.ok { "PASS" } else { "REGRESSION" },
                            g.summary
                        );
                    }
                }
                if let (Some(ran), Some(died)) = (report.probe_ran, report.probe_died) {
                    println!("  HTTP hostile probe: {ran} calls, {died} died");
                }
                if let Some(ref why) = report.refusal_reason {
                    println!("  reason: {why}");
                }
                for f in &report.own_failures {
                    println!("  failure: {f}");
                }
            }
            Ok(if report.accepted { 0 } else { 1 })
        }
        ProjectCommands::Run {
            milestone,
            builder_cmd,
            max_attempts,
            timeout_s,
            dir,
            no_probe,
            json,
        } => {
            let project_dir = resolve_dir(dir)?;
            let backend = takt_build::ExternalCommandBackend::new(builder_cmd, timeout_s);
            let summaries = if let Some(mid) = milestone {
                vec![
                    takt_build::run_project_milestone(
                        &project_dir,
                        &mid,
                        &backend,
                        max_attempts,
                        !no_probe,
                    )
                    .await?,
                ]
            } else {
                takt_build::run_project_all(&project_dir, &backend, max_attempts, !no_probe).await?
            };
            let all_ok = !summaries.is_empty() && summaries.iter().all(|s| s.accepted);
            if json {
                println!("{}", serde_json::to_string_pretty(&summaries)?);
            } else {
                for s in &summaries {
                    println!(
                        "Milestone {} [{}]: {} ({} attempt(s))",
                        s.milestone_id,
                        s.backend,
                        if s.accepted {
                            "ACCEPTED & GUARD LOCKED"
                        } else {
                            "NOT ACCEPTED"
                        },
                        s.attempts.len()
                    );
                    if let Some(ref v) = s.final_verification
                        && let Some(ref why) = v.refusal_reason
                    {
                        println!("  reason: {why}");
                    }
                }
            }
            Ok(if all_ok { 0 } else { 1 })
        }
        ProjectCommands::Status { dir, json } => {
            let project_dir = resolve_dir(dir)?;
            let rec = takt_build::load_project(&project_dir)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                print!("{}", takt_build::format_project_status_plain(&rec));
            }
            Ok(0)
        }
        ProjectCommands::Report { dir } => {
            let project_dir = resolve_dir(dir)?;
            let rec = takt_build::load_project(&project_dir)?;
            print!("{}", takt_build::render_project_report_md(&rec));
            Ok(0)
        }
    }
}
