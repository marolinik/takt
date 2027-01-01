# Contributing to TAKT

TAKT is an Apache-2.0 modular pure-Rust workspace (22 Cargo workspace members: root `takt` CLI + 21 crates; `takt-cua` optional via `--features cua`) targeting a `< 16 MiB` release binary (`~15.1 MB` on Linux x86_64 glibc >= 2.34, zero Electron/Node/Python/Docker runtime required for TAKT itself).

## Development Setup

```bash
# Formatting and Clippy lints (enforced in CI)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run the full 22-member workspace unit + E2E test suite
cargo test --workspace

# Optional external Desktop CUA suite
cargo test --features cua --test v25_phase5_cua_laws

# Build optimized release binary
cargo build --release

# Run local harness diagnostics & self-benchmark
./target/release/takt doctor
./target/release/takt bench
```

## Architectural Principles

1. **Zero Bloat:** Every new crate dependency must justify its binary-size and compile-time impact. Prefer pure Rust (`rustls`, `ring`, bundled `rusqlite`, native `tree-sitter`) over external runtime daemons.
2. **Every Claim Has a Test or Evidence Log:** New engine, security, sandbox, or router behavior must include deterministic fail-first tests. Never claim unexecuted verification checks as passed.
3. **Security & Isolation Invariants:** External inputs cross `Untrusted<String>`, outbound prompts pass `SecretAirlock::redact`, all connector paths share `connector_sovereign_locked` + DNS-pinned `SovereignGuard`, proofs use asymmetric Ed25519 (`takt-proof/3`), and portable `.mind` archives use `ring` PBKDF2-SHA256 + ChaCha20-Poly1305 AEAD (`takt-mind-archive/2`).
4. **Strict DAG Boundaries:** `takt-uat` must NEVER depend on `takt-decide` or `takt-cua`.
