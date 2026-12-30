# TAKT v1.0.0-rc.1 Reproducible Benchmarks

Measured directly by `takt bench` on the TAKT 13-crate workspace itself (`44` source files, `472` AST symbols, ~`101,834` raw repository tokens) using the stripped LTO release binary (`windows / x86_64`).

## Measured Performance Summary

| Metric | Measured Result (`takt 1.0.0-rc.1`) | Target / Reference |
| :--- | :---: | :--- |
| **Static Single Binary Size** (5 `tree-sitter` C grammars + SQLite FTS5 + `rustls` + TUI + LSP + Sovereign Gateway/Relay) | **`9.85 MB`** | `< 15 MB` (zero Python/Node/Electron/Docker) |
| **Live Process RAM Footprint** | **`14.4 MB`** | vs 500 MB – 8 GB for Electron/Node/Docker IDEs |
| **Surgical Context Capsule Compression** | **`4,306 tok` vs `101,834 raw tok` (`95.8%` reduction)** | Keeps local 27B–32B models at peak speed & slashes Frontier spend ~10x |
| **Capsule Assembly Latency** (Ego-Graph + Airlock) | **`2.3 – 3.0 ms`** | Sub-5ms per tick |
| **Native `tree-sitter` Full-Repo Index** (`44` files / `472` symbols) | **`58 – 61 ms`** | Pure Rust, zero external indexer daemon |
| **Stage-1 AST Fail-Fast Rejection** | **`61 – 75 µs` (`0.07 ms`)** | Catches malformed patches with `0` subprocess spawns |
| **Isolated CoW Sandbox Spawn (Windows, zero Docker)** | **`21 – 23 ms`** | Win32 Job Objects (`KILL_ON_JOB_CLOSE`) + isolated `CARGO_TARGET_DIR` |
| **SQLite FTS5 BM25 Bitemporal Scar Query** | **`164 – 188 µs` (`0.18 ms`)** | Zero vector DB / embedding model in RAM |
| **End-to-End 4-Tick Cybernetic Loop (`cargo test` Oracle)** | **`~2.0 s`** | AST fail-fast → logic scar → Thrash G1→G3 escalation → Airlock → BLAKE3 audit → Git Shadow Rewind |
| **3x Speculative Parallel CoW Race + Gear 0 (0-token) Check** | **`~1.8 s`** | Picks highest-Fitness zero-warning minimal diff winner automatically |
| **Hill-Climbing Benchmark Metric Loop (`12.0ms → 1.4ms` multi-file)** | **`~1.5 s`** | Rejects `18.0ms` regression, keeps `4.5ms`, converges at `1.4ms <= 2.0ms` across 2 files |

## Reproduce Locally

```bash
cargo build --release
./target/release/takt bench
./target/release/takt bench --json
cargo test --workspace
```
