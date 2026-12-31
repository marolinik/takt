<div align="center">

# TAKT Studio

### The Anti-Vibe-Coding Workbench

**One `< 14 MB` pure-Rust binary. Hidden tests the AI can't see. Signed BLAKE3 proofs it can't forge. Native `.mind` memory across projects. Managed Kvark Cocoon local GPU advisor. Hostile fuzzing it has to survive. 100% local-first & sovereign.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Built%20with-Pure%20Rust-10b981.svg)](Cargo.toml)
[![Version](https://img.shields.io/badge/Release-v3.0.0-10b981.svg)](CHANGELOG.md)
[![Local-First](https://img.shields.io/badge/Privacy-Sovereign%20Local--First-0f172a.svg)](SECURITY.md)

<br/>

<img src="docs/assets/studio-hero.png" alt="TAKT Studio v2.1 2-Pane Chat-First Workbench with 4 Design Kits, Web On | Local LLM, and Break It Autopsy" width="100%" />

</div>

---

## ⚡ Roast & Heal Any Vibe-Coded App (Zero Config)

Point TAKT at **any existing Cursor, Lovable, Bolt, v0, or Claude Code folder** — zero `project.json` or test config required:

```bash
takt roast . --heal --card TAKT_ROAST.svg
```

TAKT auto-discovers routes, streams live hostile attacks (`malformed JSON`, `XSS`, `int64` overflow, `HTTP 5xx`, crashes) plus headless Chrome CDP DOM/console/320px audits, renders a **Crimson `1200×675` Vibe-Code Autopsy Card**, and with **1 click (`Auto-Heal & Seal BLAKE3 Proof`)** repairs the bugs live and flips the card to **Emerald (`0 ESCAPES · BLAKE3 SEALED`)**:

<img src="docs/assets/studio-break-it.png" alt="TAKT Studio v2.1 Live Break It Arena catching 11 escapes with 1-click Auto-Heal & BLAKE3 Seal" width="100%" />

---

## Why TAKT Exists

Every AI coding demo looks magical on prompt #1 — and collapses on prompt #4:

- The AI writes **soft, self-passing tests** and declares victory.
- Adding feature #3 silently **breaks feature #1**.
- Restarting the server **wipes your data** or throws `HTTP 500` the moment a user sends malformed JSON, an empty string, or an oversized integer.
- Your source code gets shipped to third-party cloud agents with no cryptographic proof that anything actually passed.

**TAKT flips the architecture upside down.** Instead of trusting an LLM's self-report, TAKT wraps any local or cloud model inside a **pure-Rust verification harness & native desktop studio**:

1. **Sealed Hidden Checks (`takt-uat/2`)** — Every milestone generates both visible checks and **sealed hidden checks** (including server restart persistence tests) that the coding model is structurally prevented from ever reading.
2. **Cumulative BLAKE3 Regression Guards** — Once Milestone `M1` is accepted, its full visible + hidden contract is sealed with BLAKE3. Every future milestone (`M2..MN`) and every compounded feature must pass **all prior locked guards with zero regressions**.
3. **Built-in HTTP Hostile Probe Fuzzer & Anti-Hollow-UI Browser Gate** — Before any HTTP brick can lock, TAKT attacks it with malformed JSON, wrong field types, empty payloads, path traversal, and `int64` overflows (`0` crashes, `0` HTTP `5xx` required). On UI/frontend milestones, TAKT also boots the live page in headless Chrome/Edge CDP to reject blank heading-only stubs, JS `SyntaxError`/`pageerror`/`console.error`, and unrendered empty containers before locking the guard.
4. **Autonomous Self-Healing + SQLite WAL State & Scar Memory** — Captures real server `stderr` tracebacks, enforces a monotonic best-attempt snapshot ratchet (content-addressed Undo checkpoints in `.takt/studio.db` — zero NTFS hard-link aliasing!), runs a clean-context Root-Cause Analyst on thrashing, audits unlocked contracts without weakening coverage, and stores cured lessons in bitemporal SQLite WAL `takt-scars`.
5. **Conversational 2-Pane Studio, 4 Design Kits & Click-to-Edit (`V`)** — Persistent streaming Agent Chat (native SSE streaming for **OpenAI-compatible, Anthropic, and Gemini** over multiplexed `/api/events`), Fast-Path Surgical Edits (`SEARCH/REPLACE`) without milestone spam, 4 zero-CDN art-directed Design Kits (`Broadcast Bold`, `Paper Light`, `Editorial`, `Precision Dark`), and isolated Click-to-Edit DOM inspection running on a dedicated second loopback proxy origin (`sandbox` + nonce-bound `postMessage`).
6. **Orthogonal Sovereign Egress, Inline `@` Skills & Hash-Pinned MCP Paste-to-Install** — Splits `llm_egress` (`LocalOnly` default) from `web_access` (`SafePublic` default with pre-DNS sovereign hostname checks + post-DNS/redirect SSRF blocking) under a master `Air-Gapped` kill-switch. Paste any `mcpServers` JSON or `SKILL.md` directly into chat or the Skills drawer for a **BLAKE3 hash-pinned Approval Card** before attaching.
7. **Cryptographically Signed Proof Receipts (`takt verify` / `takt prove`) & 1-Click Docker Export** — Every shipped app seals a `TAKT_PROOF.json` (`takt-proof/2`) receipt binding source tree hash, `project.json`, and every locked guard BLAKE3 digest with `blake3::keyed_hash` using a signing key stored strictly outside the repo in your **OS Credential Store** — immediately rejecting dual-mutation forgery — alongside `TAKT_PROOF.svg`, Markdown proof tables, and standalone `Dockerfile` + start scripts.
8. **Native Pure-Rust Sovereign `.mind` Memory (`takt-memory`, `takt memory`)** — 100% self-contained GluoMem-architecture engine embedded directly inside `takt` (`.takt/memory.mind` + `~/.takt/personal.mind`, single-writer SQLite WAL actor, I/P/B frames + GOP compaction lineage, bitemporal Knowledge Graph with `as_of()` gap precision, hybrid FTS5 BM25 + exact pure-Rust vector KNN RRF at `< 150 ms` p95 on 100k frames). Enforces `SecretAirlock` redaction before commit, prompt-injection quarantine on untrusted content, strict `Private` / `LocalOnly` egress ceilings, and opt-in cross-workspace **Trust Groups** — manageable live from Studio's **Memory Drawer**.
9. **Hardware Advisor, Managed Kvark Cocoon Sidecar (`takt-cocoon-mgr`, `takt cocoon`) & Full Git/Worktrees** — Probes your GPU VRAM/RAM/OS via `takt doctor --json` to rank fitting quantized models (`Kvark-Sparkle-2.1`, `Qwen4-35B-A3B`, `Gemma-4-31B`, `DeepSeek-V4.1-Flash`, `Qwen2.5-Coder-7B`, CPU-resident `Laya System-1`), offers 1-click **SHA-256 verified** install & supervised launch of Apache-2.0 **`kvark-cocoon v0.9.0`** auto-bound to `gear1_local` (with automatic `Ollama`/`llama.cpp` fallback), and adds full branch switching, isolated `.wt/` worktrees, commits, confirmed non-force pushes, and Verified PR creation right inside Studio's `Ctrl+O` popover.
10. **Enterprise 100k-LOC Incremental AST+SQL Graph & Sound Parallel Guard Engine (`takt-graph`, `takt-build`, `takt graph`)** — Zero 2,000-file cap; `.takt/graph_index.db` incrementally re-parses only changed Rust/TS/JS/Python/Go/SQL files, builds surgical reverse-dependency symbol capsules for `repo` monorepos, prioritizes impacted guards first for fail-fast feedback, runs bounded parallel guard workers under `SupervisedProcess`, caches unchanged isolated guards under a sound coarse-grain Merkle digest with automatic global invalidation on SQL/config/middleware/lockfile edits, enforces a mandatory full sweep before sealing `Accepted`, and protects edits with `.gitignore`-aware content-addressed blob + SQLite `VACUUM INTO` checkpoints (zero NTFS hard links).
11. **Integral CPU-Pinned System-1 (`takt-decide` / Laya-Jev) & Transactional 72-Hour `/goal` Engine (`takt-goal`, `takt resume --goal-id`)** — Speaks wire-compatible `/v1/systemone` (CPU-pinned Apache-2.0 Laya with 0 MB GPU VRAM contention or optional hosted Jev under `CloudAllowed`) with upward uncertainty bias, risk floors, prompt-injection passage screening, and a locked offline eval gate (`100%` vs `25%` naive baseline, `0` dangerous down-routes). Pairs with an authoritative SQLite WAL `.takt/goals.db` + BLAKE3 hash-chained journal for crash-recoverable multi-day `/goal` runs with hard token/USD/72h circuit breakers, `Retry-After` outage parking, and **Morning Progress Replay** in Studio & CLI.
12. **Optional Feature-Gated External Desktop CUA (`takt-cua`, `--features cua`)** — Native OS Accessibility Tree observer (`Windows UIA/Win32`, `macOS AXUIElement`, `Linux AT-SPI2`) on dedicated OS threads with hard `500 ms` watchdogs (`< 15 ms` p99), OS pre-flight (`UIPI`/`TCC`/`Wayland`), bounded Safe Candidate Table (`<= 32` rows), fail-closed out-of-band BLAKE3 human approval for Send/Delete/Pay/Auth/Credentials, **500/500 adversarial safety suite (`0` unauthorized clicks)**, and conditional Windows Authenticode / macOS Developer ID release signing ([docs/SIGNING.md](docs/SIGNING.md)).
13. **Sovereign Team Ecosystem & Viral Launch (`v3.0.0`)** — Pure-Rust encrypted portable `.mind` archive export/import (`takt memory export|import`, Encrypt-then-MAC BLAKE3, 100% air-gap friendly), **Opt-In Universal Guard Packs** (`auth-rbac`, `sql-persistence`, `http-rest-hardening`, `frontend-anti-hollow` — zero raw source code), official reusable **GitHub PR Proof Action** (`.github/actions/takt-proof/action.yml` + `takt verify --pr-comment`), **Public Escape Board**, and a **30-second zero-API-key first-launch demo** (`takt demo` / Studio `▶ 30s Zero-Key Demo`).

---

## 30-Second Install & Launch

TAKT ships as a **single ~12 MB static Rust binary** — no Electron, no Docker daemon, no Node or Python needed to run TAKT itself.

### macOS / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/marolinik/takt/main/install.sh | sh
takt studio
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/marolinik/takt/main/install.ps1 | iex
takt studio
```

### Build from Source

```bash
git clone https://github.com/marolinik/takt.git
cd takt
cargo install --path . --locked
takt studio
```

> **`takt studio`** launches as a sleek chromeless desktop window (`--app=` mode when Chrome/Edge/Brave is present, or pass `--browser` for a standard tab; `takt admin` remains an alias). On first run, the **10-Second Auto-Setup Wizard** scans Ollama, LM Studio, vLLM, and llama.cpp automatically — or connects OpenRouter / OpenAI / Anthropic / any LAN endpoint with API keys stored strictly in your OS keyring.

---

## Real Proof Receipt Generated by TAKT Studio

Below is an actual cryptographic SVG receipt exported directly from TAKT Studio after building a full-stack Node.js app (`pulseboard-node`) with live `@brand-mcp` tool calling on a local 35B model:

<p align="center">
  <img src="docs/assets/sample-proof-card.svg" alt="TAKT Verifiable Proof Receipt SVG" width="760" />
</p>

---

## Inside TAKT Studio

### 1. Verified Brick Pipeline, Live Colorized Diffs & Factorio Compounding

Watch every milestone climb from `pending` to **`GUARD LOCKED`** with live colorized unified diffs, real-time elapsed timers, hostile probe survival counters, and **`+ Add & Build Brick`** to keep compounding features with zero regressions:

<img src="docs/assets/studio-verified-pipeline.png" alt="TAKT Studio Verified Milestone Pipeline and Live Colorized Diffs" width="100%" />

### 2. Inline `@` Skills & Live MCP Connectors (stdio / HTTP / REST / CLI)

Type `@` in any prompt to summon Skills or live Connectors inline. Connect any local MCP stdio server, HTTP/SSE MCP server, OpenAPI/REST endpoint (with `env:SECRET` headers), or local CLI — test and discover tools live in one click, or import existing `SKILL.md` directories:

<img src="docs/assets/studio-skills-mcp.png" alt="TAKT Studio Inline Skills and Live MCP Connectors Manager" width="100%" />

### 3. Verifiable Proof Card & 1-Click Standalone Docker Export

Click **Proof Card** on any project to inspect its BLAKE3 master digest, download `TAKT_PROOF.svg`, copy a Markdown proof table for PRs/READMEs, or export a ready-to-deploy `Dockerfile` + `start.sh` + `start.ps1` + `DEPLOY.md`:

<img src="docs/assets/studio-proof-card.png" alt="TAKT Studio Verifiable Proof Receipt and Standalone Export Modal" width="100%" />

### 4. Embedded Live App Preview

As soon as the final brick locks, TAKT automatically boots your built app, waits for `/health`, and opens it right inside the embedded **Live App** tab:

<img src="docs/assets/studio-live-app.png" alt="TAKT Studio Embedded Live App Preview running built Node.js app" width="100%" />

---

## Measured Evidence (Zero Hype, 100% Reproducible)

Full logs and methodology live in [benchmarks/RESULTS.md](benchmarks/RESULTS.md) and [benchmarks/vibe_vs_takt.py](benchmarks/vibe_vs_takt.py).

### Single-Shot Vibe Coding vs. TAKT Studio (Same Local 35B Model, Same Spec)

| Metric | Single-Shot Vibe Coding | TAKT Studio (`v2.0.0`) |
| :--- | :--- | :--- |
| **Model** | `qwen4-cyber-35b-a3b` (local) | `qwen4-cyber-35b-a3b` (local) |
| **BLAKE3 Guards Locked** | 0 | **4 / 4 locked (`M1`..`M4`)** |
| **Visible + Sealed Hidden Checks** | 0 | **18 / 18 passed** (9 vis + 9 hidden) |
| **Built-in Hostile HTTP Fuzzing** | None | **157 / 157 survived (`0` died)** |
| **External Hostile Crash Check** | **Socket crash (`HTTP 0`)** on `int64` overflow `DELETE` | **0 crashes, 0 `HTTP 500`s** |
| **Prior Guard Regressions** | N/A | **0** |

### Multi-Stack Live End-to-End Shipped Apps (Local Sovereign Model)

| App | Stack | Inline Capabilities | Bricks Locked | Hostile Probes Survived |
| :--- | :--- | :--- | :--- | :--- |
| **`team-crm`** | `python-fastapi` | Auto skills | **5 / 5** | **401 / 401 (`0` died)** |
| **`bench-linear`** | `python-fastapi` | Auto skills | **4 / 4** | **157 / 157 (`0` died)** |
| **`focus-habits`** | `python-fastapi` | Auto skills | **3 / 3** | **88 / 88 (`0` died)** |
| **`pulseboard-node`** | `node-ts-sqlite` | Auto skills + live `@brand-mcp` | **3 / 3** | **60 / 60 (`0` died)** |
| **`iron-kv`** | `rust-axum-sqlite` | Auto skills (`rust-axum-service`) | **2 / 2** | **71 / 71 (`0` died)** |
| **`nebula-notes`** | `python-fastapi` | `@strict-json-envelope` + live `@brand-mcp` | **2 / 2** | **42 / 42 (`0` died)** |

### Core Conformance & UX Velocity Benchmarks

| Benchmark | Measured Result |
| :--- | :--- |
| **RFC 9535 JSONPath (from 17-line stub)** | **738 / 738 (100.0%)** — 591/591 visible, 147/147 holdout (`0.0 pp` gap) vs. **0 / 738** across 3 single-shot baselines |
| **TAKT Studio API P95 Latency** | **`1–4 ms`** (Headless Chrome `1440×900`, [v2_ux_addiction_bench.rs](tests/v2_ux_addiction_bench.rs)) |
| **TAKT Studio Hydration / `Ctrl+K`** | **`168 ms`** hydration / **`76 ms`** Command Palette / **`0`** console or `5xx` errors |
| **Single Binary & RAM (`takt bench`)** | **`11.93 MB`** static release binary · **`15.2 MB`** live RAM · **`104 µs`** Stage-1 AST fail-fast · **`168 µs`** SQLite FTS5 scar query |

---

## CLI Power-User Commands

Everything in TAKT Studio is also scriptable from the terminal:

```bash
# Launch TAKT Studio desktop workbench (alias: `takt admin`)
takt studio

# 30-second zero-API-key live demo ("AI built it. TAKT broke it, healed it, and sealed it.")
takt demo

# Roast & heal any existing vibe-coded repo (zero config)
takt roast . --heal --card TAKT_ROAST.svg

# Multi-milestone verified project workflow (or attach to existing monorepo with --stack repo)
takt project init my-app --stack python-fastapi --goal "B2B CRM with SQLite and dashboard"
takt project plan
takt project build --all
takt project status

# Signed proofs, GitHub PR comment, portable encrypted .mind memory, Guard Packs, System-1 & 72h /goal
takt prove
takt verify --pr-comment
takt memory export backup.mind.enc --passphrase "your-passphrase"
takt packs install auth-rbac
takt escape-board
takt cocoon doctor
takt graph stats
takt decide eval
takt goal start "Migrate billing service with zero guard regressions" --max-hours 72 --max-cost 25
takt resume --goal-id <goal-id>

# Closed-loop verified editing on any existing repository (shadow workspace + double-pass)
takt loop --file src/lib.rs --goal "Fix edge cases" --oracle "cargo test" --guard "cargo test" --apply

# Conformance climb with monotonic ratchet & banking
takt climb --file src/lib.rs --goal "Implement RFC spec" --oracle "cargo test" --max-minutes 60

# Undo last applied run atomically
takt undo

# Run reproducible harness self-benchmark & audit BLAKE3 ledger
takt bench
takt audit --verify
```

---

## Security & Sovereign-by-Default Design

TAKT defaults to **`sovereign = true`**:

- **Strict Loopback / Private LAN Enforcement:** Refuses outbound cloud model or public HTTP/MCP connector traffic while `sovereign = true` (defeating host-prefix spoofing like `127.0.0.1.evil.com`).
- **OS Keyring Storage:** API keys live in Windows Credential Manager, macOS Keychain, or Linux Secret Service — never plaintext project files. Connectors support `env:SECRET_NAME` expansion.
- **Per-Start 128-Bit Auth Token + Host Validation:** Local Studio binds strictly to `127.0.0.1` with a fresh cryptographic token and refuses cross-origin mutations (`HTTP 403`).
- **Path-Traversal & Guard Protection:** Builder file writes cannot modify `.takt/` or `.git/` or escape the project root.

See [SECURITY.md](SECURITY.md) for the complete zero-trust threat model.

---

## Workspace Architecture

TAKT is organized as a modular 21-crate pure-Rust workspace (`22` Cargo members including root CLI; `takt-cua` feature-gated via `--features cua`):

- `takt-admin` — Embedded zero-CDN Stitch Studio UI (`/__takt/*`), desktop launcher, multiplexed `/api/events` SSE streamer, isolated Click-to-Edit preview proxy, Memory Drawer, **Goals & Morning Replay Drawer**, Cocoon Advisor modal, Git/Worktree popover, Proof Card SVG generator, and standalone Docker exporter
- `takt-build` — Multi-milestone orchestrator, conversational surgical-edit agent, Roast & Heal engine, autonomous `/goal` phase runner, sound coarse-grain Merkle parallel guard runner, safe content-addressed blob + SQLite `VACUUM INTO` checkpoints, signed `takt-proof/2` receipts, and Inline Skills + hash-pinned MCP/HTTP/CLI Capabilities
- `takt-decide` — Integral CPU-pinned System-1 decision layer (`/v1/systemone`, Apache-2.0 Laya / Jev protocol, upward uncertainty bias, risk floors, prompt-injection screening, locked offline routing eval gate, fail-closed CUA action selector; never imported by `takt-uat`)
- `takt-goal` — Authoritative transactional SQLite WAL `/goal` ledger & BLAKE3 hash-chained `RunJournal` (`.takt/goals.db`), DAG crash recovery (`takt resume --goal-id`), hard budget circuit breakers, `Retry-After` outage parking, and Morning Progress Replay
- `takt-cua` *(optional `--features cua`)* — Pure-Rust external desktop Computer Use via native OS Accessibility Trees (`500 ms` watchdog, `UIPI`/`TCC`/`Wayland` pre-flight, `<= 32` Safe Candidate Table, out-of-band BLAKE3 human approval, 500-prompt adversarial safety suite)
- `takt-memory` — Self-contained pure-Rust GluoMem `.mind` engine over SQLite WAL (I/P/B frames, bitemporal Knowledge Graph, hybrid FTS5 + exact vector KNN RRF, SecretAirlock redaction, taint quarantine, Trust Groups, and SQL-enforced egress ceilings)
- `takt-cocoon-mgr` — Local GPU/RAM hardware advisor and SHA-256 verified Apache-2.0 `kvark-cocoon` sidecar lifecycle manager
- `takt-uat` — `takt-uat/2` visible + sealed acceptance contract runner, managed HTTP server lifecycle with `stderr` capture, HTTP Hostile Probe fuzzer, and pure-Rust CDP headless browser verifier
- `takt-engine` / `takt-oracle` / `takt-sandbox` — Shadow-workspace closed-loop repair engine with shared cross-OS `ProcessSupervisor` (Win32 Job Objects / Unix `killpg` / env-secret scrubbing)
- `takt-router` / `takt-sec` / `takt-scars` / `takt-graph` — Cognitive Gearbox SSE router (OpenAI-compat, Anthropic, Gemini), Pre-DNS Sovereign + SSRF Airlock & OS Keystore, SQLite FTS5 scar memory, and unlimited incremental 6-language + SQL `tree-sitter` AST graph indexer

---

## Contributing & License

Contributions, custom Skills, MCP connector templates, and multi-stack benchmarks are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
