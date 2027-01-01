# TAKT Studio — Measured Benchmark & Evidence Log

Every number below cites its exact model, sample size (`n`), and in-repo evidence artifact. Unfavourable results are reported alongside favourable results.

---

## 1. PROOF-001 (WO-001): RFC 9535 Conformance (`738/738`) vs. 10 Held-Out Defects (`6/10` FAIL)

Executed with frozen `takt 1.0.0-rc.1` on local **`kvark-sparkle-2.0`** (`sovereign = true`, zero cloud calls).

- **Rung R2 — RFC 9535 JSONPath from a 17-line stub ([docs/evidence/wo001_rfc9535_738.json](../docs/evidence/wo001_rfc9535_738.json)):**
  - TAKT closed loop (`takt climb`, `40` ticks, `14m 25s`): **`738 / 738` (`100.0%`)** — `591/591` visible + `147/147` holdout (`0.0 pp` generalization gap).
  - 3 independent single-shot baselines on the same model: **`0 / 738`** (`0/3` compiled).
- **Gate G1 — 10 held-out defects in TAKT itself ([docs/evidence/wo001_g1_summary.md](../docs/evidence/wo001_g1_summary.md)):**
  - **FAILED (`6 / 10` green vs. `9 / 10` threshold; trailed single-shot baseline `7 / 10`).**
  - Root causes documented in `wo001_g1_summary.md`: `H01` and `H02` hit a `tree-sitter-rust` false syntax error on `&raw` borrows; `H09` was derailed by unrelated pre-existing `H07` failures leaking into guard output; `H07` reached `4/5` tests in shadow before the 10-minute cap.

---

## 2. PROOF-003 (WO-003): 30 Real Rust Bugs vs. Free Coding Agents (`BEHIND`)

Controlled comparison across `30` real Rust repository defects (`720` judged runs total; exact raw score table in [docs/evidence/proof003_set1_score.txt](../docs/evidence/proof003_set1_score.txt) and [docs/evidence/proof003_set1_summary.json](../docs/evidence/proof003_set1_summary.json)):

| Arm | Runs | Green Rate | Clean Rate | Avg Wall / Run | Calls / Run | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| Baseline single-shot (`B`) | 90 | `0.311` | `0.311` | `4 s` | `1.0` | `0.656` false-done rate |
| TAKT `T0` | 90 | `0.767` | `0.756` | `167 s` | `14.1` | — |
| TAKT `T1` | 180 | `0.756` | `0.728` | `182 s` | `13.9` | Behind all 3 agent baselines (`p = 0.008–0.025`) |
| TAKT `T3` (with probes) | 90 | `0.822` | `0.778` | `182 s` | `12.6` | `0.000` false-done |
| `X:mini` | 90 | `0.989` | `0.944` | `59 s` | `21.2` | Free open agent baseline |
| `X:opencode` | 90 | `1.000` | `0.978` | `91 s` | `21.4` | Free open agent baseline |
| `X:pi` | 90 | `0.978` | `0.956` | `46 s` | `16.1` | Free open agent baseline |

**Verdict (`H2 field: BEHIND`):** On general multi-file bug-fixing over `30` Rust defects with the same model, TAKT (`0.73–0.78` clean, `167–182 s`) trailed `X:mini` (`0.944`, `59 s`), `X:pi` (`0.956`, `46 s`), and `X:opencode` (`0.978`, `91 s`). A pre-registered re-evaluation on Sparkle 2.2 is planned in `WO-010`.

---

## 3. Single-Run (`n = 1`) Exploratory Check: Single-Shot Vibe Coding vs. TAKT Studio

> **Caveat (`n = 1`):** This comparison is a single run (`n = 1`) executed with local `qwen4-cyber-35b-a3b` on `takt v2.0.0`, NOT a multi-trial statistical benchmark. HTTP `501 Not Implemented` on unimplemented verbs is excluded from crash/500 failure counts in `benchmarks/vibe_vs_takt.py`.

Run it yourself against any local or cloud OpenAI-compatible model:

```bash
python benchmarks/vibe_vs_takt.py \
  --takt-bin ./target/release/takt \
  --endpoint http://127.0.0.1:8080/v1 \
  --model Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL
```

| Metric (`n = 1`, `qwen4-cyber-35b-a3b`, `v2.0.0`) | Single-Shot Vibe Coding | TAKT Studio (`v2.0.0`) |
| :--- | :--- | :--- |
| **Milestones BLAKE3 Guard Locked** | 0 | **4 / 4 locked** (`M1`..`M4`) |
| **Visible + Sealed Checks** | 0 | **18 / 18 passed** (9 visible + 9 sealed) |
| **TAKT Built-in Hostile HTTP Probe** | Not run | **157 / 157 survived** |
| **External 20-Attack Crash / `5xx` (excl. `501`)** | **1 socket crash (`HTTP 0` on `DELETE` int64 overflow)** | **0 crashes, 0 HTTP `500`s** |
| **Wall Time** | `17.4 s` | `418.7 s` |

---

## 4. Studio UX Velocity & Harness Self-Benchmarks

- **Headless Chrome UX Benchmark (`tests/v2_ux_addiction_bench.rs`, `1440×900`):**
  - Studio cold hydration: `168–305 ms`; local API P95: `1–4 ms`; `Ctrl+K` palette: `76–141 ms`; `0` console/page/HTTP 5xx errors.
- **Harness Self-Benchmark (`takt bench`):** Run `./target/release/takt bench --json` locally to measure AST indexing, Stage-1 fail-fast latency, and SQLite FTS5 scar query latency on your hardware.
