# TAKT Studio — Measured Benchmark & Live E2E Results

All measurements below were executed live on a local 35B MoE model (`qwen4-cyber-35b-a3b`, served via local `llama.cpp` with `sovereign = true`, zero cloud calls) using `takt v2.0.0`.

## 1. Reproducible Benchmark: Single-Shot Vibe Coding vs. TAKT Studio

Run it yourself against any local or cloud OpenAI-compatible model:

```bash
python benchmarks/vibe_vs_takt.py \
  --takt-bin ./target/release/takt \
  --endpoint http://127.0.0.1:8080/v1 \
  --model <your-model>
```

**Specification:** Full-stack Task & Issue Tracker (`Mini-Linear`) with `/health`, full `/api/issues` CRUD + status enum validation (`422` on invalid status, `404` on unknown ID), SQLite persistence across process restarts, and an HTML Kanban dashboard at `GET /`.

| Metric | Single-Shot Vibe Coding | TAKT Studio (`v2.0.0`) |
| :--- | :--- | :--- |
| **Model** | `qwen4-cyber-35b-a3b` (local) | `qwen4-cyber-35b-a3b` (local) |
| **Milestones BLAKE3 Guard Locked** | 0 (unstructured single file) | **4 / 4 locked** (`M1`..`M4`) |
| **Visible + Sealed Hidden Checks** | 0 | **18 / 18 passed** (9 visible + 9 sealed hidden) |
| **Prior Guard Regressions** | N/A | **0** |
| **TAKT Built-in Hostile HTTP Probe** | Not run | **157 / 157 survived (`0` died)** — caught & self-healed `1/67` on `M3` |
| **External 20-Attack Crash/500 Check** | **1 socket crash (`HTTP 0` on `DELETE /api/issues/<int64-overflow>`)** + `1` `501` (`PUT`) | **0 crashes, 0 HTTP `500`s** (only Python stdlib `501 Not Implemented` on unimplemented `PUT`) |
| **Live App Auto-Launched** | No | **Yes** (embedded `Live App` tab) |
| **Master BLAKE3 Digest** | None | `07f5685dd70836f8...` |
| **Wall Time** | `17.4 s` | `418.7 s` (4 bricks + 157 fuzz probes + self-heal) |

> **Why this matters:** Single-shot generation looked "done" in 17 seconds, booted `/health`, and passed happy-path CRUD — yet crashed the server socket (`Remote end closed connection without response`) the moment a hostile request sent an oversized integer ID. TAKT caught a similar crash during `M3` (`1/67 died`), invoked its clean-context Root-Cause Analyst, patched the handler (`+27/-21`), re-verified all prior locked guards (`2/2`), and proved `0/157` crashes before locking `M4`.

---

## 2. Multi-Stack Live End-to-End Runs (`qwen4-cyber-35b-a3b`, Local Sovereign)

| App | Stack | Inline Skills & Live MCP | Bricks Locked | Checks (Vis + Sealed) | Hostile Probe | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`team-crm`** | `python-fastapi` | Auto skills | **5 / 5** | Full CRUD + CSV + UI | **401 / 401 survived (`0` died)** | Self-healed Starlette `TemplateResponse` + SQLite `int64` overflow |
| **`pulseboard-node`** | `node-ts-sqlite` | Auto skills + live `@brand-mcp` (`131 ms`) | **3 / 3** | **12 / 12** (6 vis + 6 sealed) | **60 / 60 survived (`0` died)** | Proves Node.js + live MCP stdio + 1-click Docker/Proof export |
| **`iron-kv`** | `rust-axum-sqlite` | Auto skills (`rust-axum-service`) | **2 / 2** | **10 / 10** (5 vis + 5 sealed) | **71 / 71 survived (`0` died)** | Compiled pure-Rust HTTP binary (`Cargo.toml` + `src/main.rs`) in **246.0 s**; self-healed `M1` body parser via Root-Cause Analyst + Contract Audit (`1` scar), auto-launched in Live App (`8c794f551742f69a...`) |
| **`nebula-notes`** | `python-fastapi` | `@strict-json-envelope` + live `@brand-mcp` (`95 ms`) | **2 / 2** | **10 / 10** (5 vis + 5 sealed) | **42 / 42 survived (`0` died)** | Finished in **116.1 s**; served runtime MCP secret `TAKT-NEBULA-9942` |
| **`slagalica-v202`** | `python-fastapi` | Auto skills (`frontend-polished-ui` via `auto:kviz`) | **2 / 2** | **8 / 8** (4 vis + 4 sealed) | **42 / 42 survived (`0` died)** | Finished in **137.0 s** (`v2.0.2`); Chrome CDP Anti-Hollow-UI gate caught a real JS `SyntaxError` on `M2` Attempt 1 and self-healed it into a 6-game Serbian Slagalica UI (`2` scars) |
| **`bench-linear`** | `python-fastapi` | Auto skills | **4 / 4** | **18 / 18** (9 vis + 9 sealed) | **157 / 157 survived (`0` died)** | Self-healed `1/67` hostile probe failure on `M3` |
| **`focus-habits`** | `python-fastapi` | Auto skills | **3 / 3** | **14 / 14** (7 vis + 7 sealed) | **88 / 88 survived (`0` died)** | Finished in **157.3 s**; `M1` self-healed on attempt 3 |

---

## 3. Studio UX Velocity & Core Conformance Proofs

- **Headless Chrome UX Benchmark (`tests/v2_ux_addiction_bench.rs`, `1440×900`):**
  - Studio cold hydration: **`168–305 ms`**
  - Local API P95 latency: **`1–4 ms`** (25× faster than Linear's `< 100 ms` bar)
  - `Ctrl+K` Command Palette open: **`76–141 ms`**
  - Console / page / HTTP `5xx` errors: **`0`**, Horizontal overflow: **`0`**
  - Single-binary size (`cargo build --release`): **`~12.5 MB`** (zero Node/Python/Electron runtime needed for TAKT itself)
- **Core Loop Conformance Proof (RFC 9535 JSONPath from 17-line stub):**
  - TAKT closed loop: **738 / 738 (100.0%)** — 591/591 visible + 147/147 holdout (`0.0 pp` generalization gap, 40 ticks).
  - 3 independent single-shot baselines on the same model: **0 / 738** (0/3 compiled).
