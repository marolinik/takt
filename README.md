<div align="center">

# TAKT Studio

### Verification-First Sovereign Coding Harness & Local Workbench

**Single `< 16 MiB` Rust-core binary (bundled SQLite, tree-sitter & `ring`; verified in 3-OS GitHub Actions CI: `14.86 MiB` Linux x86_64 with live `bwrap`, `11.49 MiB` macOS arm64 with live `sandbox-exec`, `13.50 MiB` Windows x86_64 recording `staged_host_no_os_sandbox`). Asymmetric Ed25519 proof receipts (`takt-proof/3`). Content-based hostile HTTP probing. Sovereign local-first by default.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Built%20with-Rust-10b981.svg)](Cargo.toml)
[![Release](https://img.shields.io/badge/Release-v3.1.0-10b981.svg)](CHANGELOG.md)
[![Local-First](https://img.shields.io/badge/Privacy-Sovereign%20Local--First-0f172a.svg)](SECURITY.md)

<br/>

<img src="docs/assets/studio-hero.png" alt="TAKT Studio 2-Pane Chat-First Workbench" width="100%" />

</div>

---

## What TAKT Does (Verified by Tests)

TAKT is a **verification gate and sovereign local workbench** wrapping local or cloud coding models (OpenAI-compatible, Anthropic, Gemini) inside deterministic regression locks, hostile probing, and cryptographic proof receipts:

1. **Closed-Loop Repair & Regression Locks (`takt loop` / `takt project`)** — Freezes test suites and milestone contracts with BLAKE3 digests, rejects out-of-scope or test-tampering edits, banks progress via monotonic snapshots, and restores cleanly with `takt undo` ([tests/wo001_laws.rs](tests/wo001_laws.rs), [tests/e2e_loop.rs](tests/e2e_loop.rs)).
2. **Staged Sealed Checks with Explicit Isolation Posture (`takt-uat/2`)** — Sealed hidden cases are stripped from builder & audit prompts, blocked in Studio's `/api/fs/*` file viewer, automatic contract rewriting is OFF by default (`allow_contract_heal = false`), and target apps/commands execute inside an isolated temp staging copy excluding `.takt/` and `.git/` wrapped in `bwrap` (Linux) or canonicalized `sandbox-exec` (macOS) with a minimal allowlisted environment. On Windows (which lacks unprivileged kernel read-isolation), TAKT explicitly records `isolation_level: "staged_host_no_os_sandbox"` in the proof receipt rather than claiming OS sandboxing ([tests/wo010_35_36_probe_and_isolation_tests.rs](tests/wo010_35_36_probe_and_isolation_tests.rs)).
3. **Asymmetric Ed25519 Signed Proof Receipts (`takt prove` / `takt verify`)** — Seals `TAKT_PROOF.json` (`takt-proof/3`) using an Ed25519 private key stored in your OS Credential Store (or `0600` key file on headless Unix). Refuses to seal or verify if `checks_executed == 0`, any milestone failed, or any hostile escape occurred. Verifiers need only the public key via `takt verify --pubkey <hex>`; `--ci` trusts strictly out-of-band pinned keys (`--pubkey` / `TAKT_TRUSTED_PUBKEYS`) and never unions untrusted repo files ([tests/wo010_34_proofs_and_action_tests.rs](tests/wo010_34_proofs_and_action_tests.rs), [tests/wo010_council_hardening_tests.rs](tests/wo010_council_hardening_tests.rs)).
4. **Content-Based Hostile HTTP Probing & Zero-Config Roast (`takt roast`)** — Auto-detects Vite+React, Next.js, TanStack Start, FastAPI (with or without `uvicorn.run`), Flask (`methods=[...]`), Express/Node, and Rust apps (Vite+React, Next.js, TanStack Start & Flask verified via discovery tests; Express/Node, FastAPI & Rust verified with live HTTP boot tests in [tests/wo010_37_roast_frameworks_tests.rs](tests/wo010_37_roast_frameworks_tests.rs)). Judges responses by **content, not just HTTP status** — catching reflected and stored XSS, path traversal (`/etc/passwd` + outside-stage canary), error-based and boolean-differential SQL injection, unauthenticated admin route exposure, `HTTP 5xx`, and crashes ([tests/wo010_35_36_probe_and_isolation_tests.rs](tests/wo010_35_36_probe_and_isolation_tests.rs)).
5. **Sovereign-by-Default Network, Repo-Config & Connector Quarantine, and Secret Airlock** — `sovereign = true` by default; every connector path (including `@web`) shares one `connector_sovereign_locked` guard with DNS-pinned IP validation and `.no_proxy()`, blocking non-local egress across Studio, build loops, and chat. Unapproved cloned repo `.takt/takt.toml` files cannot exfiltrate `api_key_env` or OS KeyStore secrets or weaken `sovereign`, and unapproved repo `.takt/connectors.json` executable/secret-bearing connectors are quarantined outside the repo ([tests/wo010_32_33_security_tests.rs](tests/wo010_32_33_security_tests.rs), [tests/wo010_council_hardening_tests.rs](tests/wo010_council_hardening_tests.rs)).
6. **Sparkle 2.2 Local GPU Advisor & Managed Kvark Cocoon Sidecar (`takt cocoon`)** — Defaults to `Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL` and matches Cocoon's VRAM recommendations (`UD-Q4_K_XL` for 8–32 GB NVIDIA GPUs, `UD-Q6_K_XL` at 48 GB, `Q8_0` from 76 GB), with Ollama / llama.cpp fallbacks for non-fitting GPUs, Apple Silicon, and CPU-only hosts. `takt cocoon start` streams download/load progress, passes `--max-seq` (`>= 32768`) and CSPRNG `COCOON_API_KEY` via env var, and stores the real `/v1/models` ID and context length. *(Note: loading Sparkle 2.2 GGUF requires Kvark Cocoon `>= 0.9.1`, or pointing `TAKT_COCOON_BIN` at a local build until Cocoon `v0.9.1` is published.)* ([tests/wo010_part2_sparkle22_tests.rs](tests/wo010_part2_sparkle22_tests.rs)).
7. **Native `.mind` Memory (`takt-memory`)** — SQLite WAL project + personal memory stores with hybrid FTS5 BM25 + vector KNN search, full lossless export/import (no 500-entry clamp), and `ring` PBKDF2-HMAC-SHA256 (`600,000` rounds) + ChaCha20-Poly1305 AEAD (`takt-mind-archive/2`) encrypted archives ([tests/wo010_32_33_security_tests.rs](tests/wo010_32_33_security_tests.rs), [tests/v30_phase6_ecosystem_launch_laws.rs](tests/v30_phase6_ecosystem_launch_laws.rs)).
8. **Transactional `/goal` Autonomous Execution (`takt goal`, `takt resume`)** — SQLite WAL `.takt/goals.db` + BLAKE3 hash-chained journal backed by `LlmGoalPhaseExecutor` with mandatory verification oracle/guard checks, case-insensitive `PolicyGate` write enforcement, cloud cost estimation, and `Cancelled`/`PausedBudget` preservation across crash recovery ([tests/wo010_38_goal_and_decide_tests.rs](tests/wo010_38_goal_and_decide_tests.rs), [tests/wo010_council_hardening_tests.rs](tests/wo010_council_hardening_tests.rs)).
9. **System-1 Decision Engine (`takt-decide`)** — Speaks `/v1/systemone` and local OpenAI-compatible `/v1/chat/completions` (e.g. CPU-pinned Laya or local Sparkle 2.2) with an upward-safe calibrated fallback, prompt-injection screening, and a 23-prompt unseen evaluation (`takt decide eval --live`) ([tests/wo010_38_goal_and_decide_tests.rs](tests/wo010_38_goal_and_decide_tests.rs)).
10. **Optional External Desktop CUA (`--features cua`, `takt-cua`, experimental)** — Window-level accessibility observation (`Windows EnumWindows/GetWindowTextW` with UIPI elevation check — full Chromium/Electron UIA subtree traversal not yet implemented — `macOS System Events` via `osascript`, `Linux AT-SPI2`) under a `500 ms` watchdog, bounded Safe Candidate Table (`<= 32` rows), verified-focus native actuation (`SendInput` / `osascript` / `xdotool`, strictly separated from policy dry-runs), Ed25519 non-forgeable `HumanApprovalReceipt`, and 500 distinct adversarial scenarios (`0` unauthorized actuator calls) ([crates/takt-cua/tests/wo010_38_cua_real_tests.rs](crates/takt-cua/tests/wo010_38_cua_real_tests.rs), [tests/v25_phase5_cua_laws.rs](tests/v25_phase5_cua_laws.rs)).
11. **Live Model Demo & Stored Escape Board (`takt demo`, `takt escape-board`)** — `takt demo` breaks a sample buggy app, repairs it live using your configured model (e.g. Sparkle 2.2), re-probes to `0` escapes, and seals an Ed25519 proof (`takt demo --replay` and Studio's Replay button run an explicitly labeled `[SCRIPTED REPLAY — No LLM Call]` demonstration). `takt escape-board` reads strictly from persisted `.takt/studio.db` roast runs and verified `TAKT_PROOF.json` files ([tests/wo010_39_demo_and_escape_board_tests.rs](tests/wo010_39_demo_and_escape_board_tests.rs)).

---

## Measured Evidence (Including Unfavourable Results)

Every claim below links directly to an archived file in this repository. **On real multi-file Rust bug fixing (`PROOF-003 SET-1`), TAKT currently trails free coding agents (`0.728–0.778` vs `0.944–0.978`, `2–4×` slower) and missed `H1 honest stop` (`3` false-done / `360` runs).** Sparkle 2.2 field standing is unmeasured until the pre-registered `PROOF-003b` evaluation runs. Full tables live in [benchmarks/RESULTS.md](benchmarks/RESULTS.md).

| Evaluation | Model | Result | Verdict | Evidence File |
| :--- | :--- | :--- | :--- | :--- |
| **PROOF-001 / R2: RFC 9535 JSONPath from 17-line stub** | `kvark-sparkle-2.0` (local) | **738 / 738 (100.0%)** (`591` vis + `147` holdout, `0.0 pp` gap) vs. **0 / 738** across 3 single-shot runs | **Strong** | [docs/evidence/wo001_rfc9535_738.json](docs/evidence/wo001_rfc9535_738.json) |
| **PROOF-001 / G1: 10 held-out defects in TAKT itself** | `kvark-sparkle-2.0` (local) | **6 / 10 green** vs. `7 / 10` single-shot baseline (`9 / 10` pass threshold missed) | **Failed** | [docs/evidence/wo001_g1_summary.md](docs/evidence/wo001_g1_summary.md) |
| **PROOF-003 (SET-1): 30 real Rust bugs vs. free agents** | Same local model (`720` judged runs) | TAKT **`0.728–0.778` clean** (`167–182 s`/run; `H1 honest stop: NOT SUPPORTED`, `3/360` false-done) vs. `X:mini` **`0.944`** (`59 s`), `X:pi` **`0.956`** (`46 s`), `X:opencode` **`0.978`** (`91 s`) | **Behind** | [docs/evidence/proof003_set1_score.txt](docs/evidence/proof003_set1_score.txt), [summary.json](docs/evidence/proof003_set1_summary.json) |
| **Exploratory `n = 1` Vibe vs. Studio check** | `qwen4-cyber-35b-a3b` (`v2.0.0`, `n = 1`) | Single-shot: `1` socket crash (`HTTP 0`); Studio: `4/4` locked, `157/157` probes, `0` crashes (`418.7 s` vs `17.4 s`) | **Single run (`n = 1`)** | [benchmarks/RESULTS.md](benchmarks/RESULTS.md), [benchmarks/vibe_vs_takt.py](benchmarks/vibe_vs_takt.py) |
| **Studio UX Latency (Headless Chrome `1440×900`)** | Local Studio | `1–4 ms` local API P95, `168–305 ms` cold hydration, `0` console/5xx errors | **Verified in local test suite** | [tests/v2_ux_addiction_bench.rs](tests/v2_ux_addiction_bench.rs) |

### Known Limits (`v3.1.0`)

- **Windows Isolation Posture:** Windows lacks unprivileged kernel read-isolation; TAKT stages into an isolated temp directory without `.takt/`/`.git/` and honestly stamps `isolation_level: "staged_host_no_os_sandbox"` in `TAKT_PROOF.json` rather than claiming OS sandboxing.
- **`takt prove` / `--seal-only` Trust Boundary:** `takt prove` runs a live HTTP hostile roast and then seals `TAKT_PROOF.json` with your local signing key, also incorporating any milestone guard records present in `.takt/project/project.json`; `takt prove --seal-only` seals previously persisted `.takt/studio.db` roast and/or `.takt/project/project.json` results without re-running checks. Never sign untrusted third-party workspaces with a CI-trusted key before verifying their `.takt/project/` state; in CI, pin `takt verify --ci --pubkey <key>` strictly to keys controlled by trusted runners.
- **Self-Contained `/goal` Oracles:** `/goal` verifies pre-existing repo test suites (e.g. `cargo test` / `npm test`) or locked milestone guards before accepting writes, but relies on the repository's own test runner when no frozen `takt-uat/2` milestone guard is attached.
- **Prebuilt Architectures:** Official release binaries currently target `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, and `x86_64-pc-windows-msvc` (Linux/Windows ARM64 build from source with `cargo install --git https://github.com/marolinik/takt --locked takt`).

---

## Install & Quick Start

The base binary stays under `< 16 MiB` (`14.86 MiB` Linux x86_64, `11.49 MiB` macOS arm64, `13.50 MiB` Windows x86_64; no Electron/Node/Python/Docker required to run TAKT itself).

> **Linux prerequisite (`bubblewrap`):** Verification commands, `takt roast`, and `takt demo` fail closed on Linux when `bwrap` is unavailable. Install `bubblewrap` (`sudo apt-get install -y bubblewrap` on Debian/Ubuntu, `sudo dnf install bubblewrap` on Fedora) and ensure unprivileged user namespaces are permitted; inside outer container sandboxes without userns, set `TAKT_ALLOW_UNSANDBOXED=1` to opt out explicitly.

### Recommended: Verify Checksummed Release Archive or Build from Source

```bash
# Option 1 — Build from source (verifiable local build)
git clone https://github.com/marolinik/takt.git
cd takt
cargo install --path . --locked
takt studio

# Option 2 — Download release tarball/zip + SHA256SUMS.txt from GitHub Releases and verify before extracting
sha256sum -c SHA256SUMS.txt
```

### Convenience Installer Scripts (Fail-Closed `SHA256SUMS.txt` Verification)

Both scripts verify `SHA256SUMS.txt` fail-closed before extracting; inspect before piping:

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/marolinik/takt/main/install.sh -o install.sh
less install.sh && sh install.sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/marolinik/takt/main/install.ps1 -OutFile install.ps1
Get-Content install.ps1; .\install.ps1
```

---

## CLI Quick Reference

```bash
# Launch TAKT Studio desktop workbench (alias: `takt admin`)
takt studio

# Start local Sparkle 2.2 on Kvark Cocoon (streams progress, sets --max-seq >= 32768, binds gear1_local)
takt cocoon advisor
takt cocoon start
takt cocoon stop

# Live demo with configured model (or explicit deterministic scripted replay without LLM)
takt demo
takt demo --replay

# Zero-config hostile probe & heal on any repo (Vite, Next.js, TanStack Start, FastAPI, Flask, Express, Rust)
takt roast . --heal --card TAKT_ROAST.svg

# Multi-milestone verified project workflow (real FastAPI/uvicorn, Node TS+SQLite, Rust Axum+SQLite, or Repo)
takt project init my-app --stack python-fastapi --goal "B2B CRM with SQLite and dashboard"
takt project plan
takt project build --all

# Asymmetric Ed25519 proofs, offline verification, encrypted .mind archives, System-1 & /goal
takt prove
takt verify --pubkey <64-hex-ed25519-pubkey> --pr-comment
takt memory export backup.mind.enc --passphrase "your-passphrase"
takt decide eval --live
takt goal start "Implement feature X with regression guards" --max-hours 72 --max-cost 25
takt resume --goal-id <goal-id> --run
takt escape-board

# Closed-loop verified editing on an existing repo
takt loop --file src/lib.rs --goal "Fix edge cases" --oracle "cargo test" --apply
takt undo
```

---

## Workspace Architecture (22 Cargo Members)

- `takt-admin` — Embedded zero-CDN Studio UI (`/__takt/*`), multiplexed `/api/events` SSE, isolated Click-to-Edit preview proxy, Memory/Goals/Cocoon/Git drawers, Proof SVG & Docker exporter
- `takt-build` — Multi-milestone orchestrator, conversational surgical-edit agent, 6-framework Roast & Heal engine, production `LlmGoalPhaseExecutor`, Merkle parallel guard runner, Ed25519 `takt-proof/3` receipts, live/replay demo, stored Escape Board, Inline Skills & Connectors
- `takt-decide` — System-1 decision layer (`/v1/systemone` + local OpenAI-compat classifier + upward-safe fallback, prompt-injection screening, locked + 23-prompt unseen eval; never imported by `takt-uat`)
- `takt-goal` — Authoritative SQLite WAL `/goal` ledger & BLAKE3 hash-chained journal (`.takt/goals.db`), crash recovery, budgets & outage parking
- `takt-cua` *(optional `--features cua`)* — External desktop Computer Use via native OS Accessibility Trees, real native OS input actuation (`NativeOsActuator`), Ed25519 `HumanApprovalReceipt`, and 500 distinct adversarial scenarios
- `takt-memory` — SQLite WAL `.mind` memory engine (I/P/B frames, hybrid FTS5 + vector KNN, `SecretAirlock`, `ring` PBKDF2-SHA256 + ChaCha20-Poly1305 AEAD portable archives)
- `takt-cocoon-mgr` — Hardware advisor aligned to Kvark Cocoon Sparkle 2.2 VRAM tiers, measured-only throughput reporting, and supervised `cocoon-serve` lifecycle
- `takt-uat` — `takt-uat/2` visible + sealed contract runner, isolated staging + `bwrap`/`sandbox-exec`, content-based hostile HTTP probe (XSS/traversal/SQLi/unauth-admin), and headless CDP browser verifier
- `takt-engine` / `takt-oracle` / `takt-sandbox` — Shadow-workspace closed-loop repair engine & cross-OS `ProcessSupervisor`
- `takt-router` / `takt-sec` / `takt-scars` / `takt-graph` / `takt-sovereign` / `takt-lsp` / `takt-web` / `takt-git` / `takt-tui`

---

## Contributing & License

Apache-2.0. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
