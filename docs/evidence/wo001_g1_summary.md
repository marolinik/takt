# PROOF-001 (WO-001) Summary — R2 Strong (738/738), G1 Failed (6/10)

Executed with frozen `takt 1.0.0-rc.1` against local `kvark-sparkle-2.0` (`sovereign = true`).

## 1. Rung R2 — RFC 9535 JSONPath from a 17-line Stub: **STRONG (738 / 738)**

- **TAKT closed loop (`takt climb`):** `591/591` visible (`100.0%`), `147/147` holdout (`100.0%`), **`738/738` total (`0.0 pp` generalization gap)** in `40` ticks (`864.6 s`).
- **Single-shot baselines (3 independent runs, same model):** `0/738` across all 3 runs (`0/3` compiled).
- Machine-readable record: [`wo001_rfc9535_738.json`](wo001_rfc9535_738.json).

## 2. Gate G1 — 10 Held-Out Defects in TAKT Itself: **FAILED (6 / 10)**

- **Threshold:** `9/10` PASS (`10/10` STRONG, `8/10` PARTIAL, `<= 7/10` FAIL).
- **TAKT closed loop:** **`6 / 10` green** (`H03`, `H04`, `H05`, `H06`, `H08`, `H10` green; `H01`, `H02`, `H07`, `H09` failed).
- **Single-shot baseline (`baseline_g1.py`, same model):** **`7 / 10` green** (TAKT trailed single-shot on G1 by 1 case).
- **Regressions introduced on green commits:** `0`.

| Case | Crate | Baseline | TAKT Loop | Ticks | Wall (s) | Root Cause of Failure |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| H01 | `takt-web` | GREEN | **RED** | 99 | 602.7 | `tree-sitter-rust 0.24` false syntax error on pre-existing `&raw` borrow (99/99 ticks rejected before `cargo`) |
| H02 | `takt-git` | GREEN | **RED** | 101 | 603.7 | Same `tree-sitter-rust` `&raw` false positive (100/101 ticks rejected before `cargo`) |
| H03 | `takt-sandbox` | GREEN | **GREEN** | 1 | 8.5 | — |
| H04 | `takt-oracle` | red | **GREEN** | 1 | 16.6 | — |
| H05 | `takt-sec` | red | **GREEN** | 7 | 48.9 | — |
| H06 | `takt-sec` | GREEN | **GREEN** | 1 | 10.9 | — |
| H07 | `takt-sec` | red | **RED** | 69 | 600.4 | Reached 4/5 passing in shadow; timed out at 10-min cap before 5th test |
| H08 | `takt-engine` | GREEN | **GREEN** | 1 | 20.8 | — |
| H09 | `takt-sec` | GREEN | **RED** | 72 | 610.6 | Unrelated pre-existing H07 failure leaked into guard failure verdict, derailing edits to `airlock.rs` |
| H10 | `takt-sovereign` | GREEN | **GREEN** | 3 | 32.1 | — |

## Combined PROOF-001 Verdict

- **Claim C2 (new spec implementation from stub):** Supported (`738/738` vs `0/738` single-shot).
- **Claim C1 (repairing existing multi-file defects):** **Not supported** (`6/10` vs `7/10` single-shot).
