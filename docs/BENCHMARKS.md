# TAKT Reproducible Benchmarks

> **Current evidence & cross-agent comparisons (including unfavourable results):** see [benchmarks/RESULTS.md](../benchmarks/RESULTS.md) and [docs/evidence/](evidence/).

## Historical `v1.0.0-rc.1` Harness Micro-Benchmarks

The table below preserves the original `takt 1.0.0-rc.1` micro-benchmark measurements taken on the earlier 13-crate workspace (`44` source files, `472` AST symbols, Windows x86_64):

| Metric | Historical `v1.0.0-rc.1` Measurement | Notes |
| :--- | :---: | :--- |
| **Release Binary Size (`v1.0.0-rc.1`)** | `9.85 MB` | Current `v3.0.x` (22 workspace members) is `~15.1 MB` on Linux x86_64 (dynamically linked to glibc >= 2.34; CI budget `< 16 MiB`) |
| **Live Process RAM Footprint** | `14.4 MB` | CLI harness process |
| **Surgical Context Capsule Compression** | `4,306 tok` vs `101,834 raw tok` (`95.8%`) | Ego-graph + airlock |
| **Capsule Assembly Latency** | `2.3 – 3.0 ms` | Per tick |
| **Native `tree-sitter` Index** (`44` files) | `58 – 61 ms` | Pure Rust |
| **Stage-1 AST Fail-Fast Rejection** | `61 – 75 µs` | Zero subprocess spawn |
| **SQLite FTS5 Scar Query** | `164 – 188 µs` | Local SQLite WAL |

## Reproduce Locally on Current Workspace

```bash
cargo build --release
./target/release/takt bench
./target/release/takt bench --json
cargo test --workspace
```
