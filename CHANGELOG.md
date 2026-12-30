# Changelog

All notable milestones of **TAKT** are documented here.

## [2.0.3] — Built-in Zero-Key `@web` Internet Search & URL Reader in TAKT Studio
- **Built-in `@web` Quarantined Connector (`takt-web`, `takt-build`):** First-class `@web` connector exposing `web_search` (zero-key DuckDuckGo HTML + Wikipedia API fallback + crates.io + optional SearXNG / Brave + `.takt/facts.db` SQLite TTL cache) and `fetch_url` (direct webpage reader with pure-Rust HTML/script stripping and `Untrusted -> SanitizedFact` prompt-injection quarantine).
- **1-Click `Web Off` / `Web On` Toggle (`takt-admin`):** Added instant top-bar toggle pill + Settings checkbox synchronized with `sovereign` lock so users stay 100% local-only by default and enable live web search & URL reading across Quick Ship planning, milestone builds, and direct repo loops in one click.

## [2.0.2] — Anti-Hollow-UI Browser Smoke Gate & Domain-Fidelity Planner
- **Automatic Anti-Hollow-UI Browser Smoke Audit (`takt-uat`, `takt-build`):** Frontend/UI HTTP milestones can no longer lock a BLAKE3 guard with a 2-heading stub or empty `<div id="quiz"></div>` shell. TAKT automatically verifies HTML structure AND boots the live page in headless Chrome/Edge CDP to enforce `0` JS `pageerror`/`console.error`/`HTTP 5xx`, `>= 3` visible interactive controls (`button`/`input`/`select`/`canvas`), non-trivial rendered content, and zero unrendered empty app containers — feeding actionable diagnostics straight into the self-healing loop.
- **Exact `TextMatcher` Failure Diagnostics (`takt-uat`):** Reports the exact missing `contains` substrings, forbidden `not_contains` hits, or regex mismatches on `body`, `header`, `stdout`, and `stderr` assertions instead of generic mismatch messages.
- **Domain-Fidelity Planner & Mandatory Starter Seed Data (`PROJECT_PLAN_SYSTEM`, `MULTI_FILE_BUILDER_SYSTEM`):** Preserves iconic multi-game / domain workflows (e.g. full *Slagalica* rounds, Kanban, CRM) instead of collapsing them into generic CRUD stubs, enforces auto-seeded starter data on first startup so `Live App` is immediately playable, expands `frontend-polished-ui` triggers to multilingual/game prompts, forbids lazy `"body contains ['html']"` UI checks, and raises builder output budget to `12,288` tokens.

## [2.0.1] — Cross-OS CI Green, Instant PowerShell PATH & Compiled Rust HTTP Stack
- **Instant Windows PowerShell Launch (`install.ps1`):** Updates `$env:Path` in the active PowerShell session alongside User PATH so `takt studio` runs immediately right after `irm ... | iex` without reopening the terminal.
- **Fast-Fail Server Startup Diagnostics (`takt-uat`):** Short-circuits repeated `server-start` failures within a suite (with full `stderr` capture) instead of re-waiting `ready_timeout_s` on every case, speeding up autonomous self-healing on broken builds by up to 6×.
- **Compiled Pure-Rust HTTP Stack & Live Preview (`takt-build`, `takt-admin`):** Added offline zero-dependency Rust HTTP target defaults (`Cargo.toml` + `src/main.rs`), `30s` cargo compile readiness window in Studio `Live App` preview, and single-`BufReader` HTTP guidance in the built-in `rust-axum-service` skill.
- **Cross-OS CI Compatibility (`takt-oracle`, `takt-engine`, integration tests):** Supported Cargo 1.95+ `build/.../out/` test binary layouts in verdict/aside parsers and bypassed macOS `socket.getfqdn()` mDNS stalls in Python HTTP test harnesses (all 372 tests green across Ubuntu, macOS, and Windows).

## [2.0.0] — TAKT Studio: The Anti-Vibe-Coding Workbench
- **`takt studio` Native Desktop Workbench (`takt-admin`, alias `takt admin`):** Chromeless desktop-app launch (`--app=`), 3-pane IDE with draggable splitters, real disk Folder Picker, live File Explorer, single-pass syntax-highlighted inline Code Editor (`Ctrl+S`), Git status/diff/commit/revert, and First-Run 10-Second Auto-Discovery Setup Wizard.
- **1-Click Quick Ship & Multi-Milestone BLAKE3 Regression Guards (`takt-build`):** Turns a single prompt into `ARCHITECTURE.md` + vertical milestones (`M1..MN`), generating both visible and **sealed hidden `takt-uat/2` checks** that the coding model never sees. Each accepted milestone seals a BLAKE3 regression guard that all later milestones and compounded features must pass with zero regressions.
- **Self-Healing Autonomous Recovery Engine:** Captures real server `stderr` tracebacks and hostile probe details, enforces a monotonic best-attempt snapshot ratchet, detects deterministic thrashing (`failure_signature`), runs a clean-context Root-Cause Analyst, auto-escalates gears (strictly respecting `sovereign = true`), runs an independent QA Contract Audit on unlocked milestones, and records lessons in `.takt/project/scars.json`.
- **Inline Skills & Live MCP/HTTP/CLI Connectors (`capabilities.rs`):** On-demand progressive skill injection (`builtin`, global, project, plus 1-click `SKILL.md` folder importer), real **MCP JSON-RPC 2.0 stdio**, **MCP HTTP/SSE**, **REST/OpenAPI**, and **sandboxed CLI** connectors with live `tools/list` discovery, inline `@` mention autocomplete across all prompts, and a multi-turn inline tool-calling loop with intra-build result caching.
- **Max-UX, Flow Telemetry & Verifiable Proof Receipts:** Embedded `Live App` preview `<iframe>`, Factorio-style `+ Add & Build Brick` compounding, fuzzy `Ctrl+K` Command Palette, colorized real-time unified diffs & live elapsed timer in the Live Activity Stream, subtle Web Audio completion chimes, 100% local 6-pillar **Flow & Addiction Score (0-100)**, **Verifiable Proof Card** (downloadable SVG certificate + Markdown table), and 1-click **Standalone Docker Bundle** export (`Dockerfile`, `start.sh`, `start.ps1`, `DEPLOY.md`, `TAKT_PROOF.svg`).

## [1.0.0-rc.1] — Launch Candidate
- **Reproducible Benchmark Harness (`takt bench`):** Live measurements of static binary size, RAM footprint, native `tree-sitter` indexing latency, Surgical Context Capsule compression ratio, Stage-1 AST fail-fast µs latency, CoW sandbox spawn ms, and SQLite FTS5 BM25 scar query latency (`docs/BENCHMARKS.md`).
- **Cross-OS Packaging & CI/CD:** Added `install.sh` (Linux/macOS with SHA256 verification), `install.ps1` (Windows PowerShell), Homebrew formula (`packaging/homebrew/takt.rb`), Winget manifest (`packaging/winget/takt.yaml`), GitHub Actions 3-OS CI (`ci.yml`), and multi-target Release Matrix (`release.yml`).
- **Launch Governance:** Added `SECURITY.md`, `CONTRIBUTING.md`, and complete launch `README.md`.

## [0.7.0] — Interactive Race Inspector & Full Launch CLI
- **1/2/3 Parallel Race Variant Inspector in `takt-tui`:** Switch live between multiple passing candidates from a speculative 3x CoW race, inspect each candidate's unified diff, Fitness Score, and Oracle latency, then merge atomically with `Enter` or reject+scar with `d`.
- **Background Janitor View (`[g]` in TUI & `takt janitor`):** Surface zero-token panic safety, complexity, and technical debt proposals ready for 1-keystroke cleanup loops.
- **Full CLI Surface:** Added `takt lsp`, `takt ci-heal`, `takt janitor`, `takt gateway`, `takt relay`, `takt bench`, and Hill-Climbing `--metric` / `--direction` / `--target` flags on `takt loop`.

## [0.6.0] — Editor-Agnostic LSP, CI Self-Heal, Tri-OS Hardening & TAKT Sovereign
- **Built-in JSON-RPC LSP Server (`takt-lsp`):** Zero-bloat stdio Language Server publishing live `tree-sitter` `// @loop:` / `todo!()` diagnostics and clickable Code Actions for VS Code, Zed, Neovim, and Cursor.
- **CI Failure → Self-Heal (`takt-git`):** Pulls failed GitHub Actions runs through `Untrusted<String>` sanitization into executable local self-healing contracts.
- **Tri-OS Kernel Sandbox Profiles (`takt-sandbox`):** Added Linux `bwrap --unshare-net` and macOS Seatbelt (`sandbox-exec`) network/write confinement profiles alongside native Win32 Job Objects.
- **TAKT Sovereign Team Layer (`takt-sovereign`):** Pure-Rust **Team Gearbox Gateway** (on-prem GPU load-balancing, RBAC tokens, per-team quotas, centralized DLP Secret Airlock, BLAKE3 audit) + **Real-Time Symbol Lease & Org-Wide Scar Relay**.

## [0.4.0] — Multi-File Loops, Persistent Pacer, Auto-Discovery, Hill-Climbing & Janitor
- **Persistent SQLite Subscription Pacer (`.takt/pacer.db`):** Rolling 5-hour Frontier quota survives restarts.
- **Multi-File Atomic Surgical Patcher:** Supports `<<< FILE: path >>>` envelopes combining `SEARCH/REPLACE` and fenced blocks across multiple files.
- **Zero-Config Provider Auto-Discovery:** Probes local Ollama, vLLM/SGLang, LM Studio, and llama.cpp runtimes + cloud key env vars in <300ms.
- **Hill-Climbing Benchmark Metric Loops:** Extracts quantitative metrics (`p99`, `BENCH_METRIC`, `ns/iter`) and retains strictly improving mutations while keeping tests green.
- **Gear 0 Deterministic Pre-Fixers & Live Vibe Preview Slots:** Automatic `rustfmt`/`gofmt` zero-token pre-pass and parallel localhost preview slots with Win32 Job Object teardown.

## [0.2.0] — Pure-Rust Cybernetic Core Vertical Slice
- Initial 11-crate workspace: 7-state Loop FSM, native `tree-sitter` 6-language AST parser & Surgical Context Capsule (≤ 4,500 tokens), Cognitive Gearbox + Thrash Detector, Tri-OS CoW Sandbox with Win32 Job Objects, SQLite WAL + FTS5 BM25 Bitemporal Scars, Quarantined Web-to-Fact Distiller, Git Shadow Refs & Scar Mining, Zero-Trust `takt-sec` (Airlock, Sovereign Guard, BLAKE3 Audit), and Dual-Altitude `ratatui` TUI.
